/**
 * The two forms a request may carry a wrapped vault key in, and what a server of
 * release 0.23.2 does with the newer one.
 *
 * Unbound: ciphertext, IV, tag, as always. Bound: the wrapper was sealed with its
 * epoch and generation as additional data, and the request carries the IV INSIDE that
 * binding and omits the plain field. A server drops fields it does not know. With the
 * IV beside the binding, an older one (a rolling restart, a downgrade while browsers
 * still run the newer app) would store the wrapper and lose what it was sealed with,
 * and with it the vault. Without the plain IV its own schema refuses the request.
 */
import { describe, it, expect } from 'vitest';
import {
  bulkReEncryptSchema,
  changePasswordSchema,
  login2faSchema,
  loginSchema,
  registerSchema,
  resetPasswordSchema,
  verifyUnlockResultSchema,
  verifyUnlockSchema,
} from '../src/index.js';
import {
  bulkReEncrypt0232,
  changePassword0232,
  register0232,
  resetPassword0232,
} from './fixtures/requestSchemas0232.js';

const EPOCH = 'Ab-dEfGhIjKlMnOp_rStUv';
const BINDING = { epochId: EPOCH, generation: 3, iv: 'bound-iv' };

interface Parser {
  safeParse: (
    input: unknown,
  ) =>
    | { success: true; data: unknown }
    | { success: false; error: { issues: { path: PropertyKey[]; message: string }[] } };
}

/** One request that carries a wrapper: its other fields, and the four names it uses. */
interface Carrier {
  name: string;
  current: Parser;
  recorded: Parser;
  rest: Record<string, unknown>;
  fields: { wrapper: string; iv: string; tag: string; binding: string };
}

const NEW_FIELDS = {
  wrapper: 'newEncryptedVaultKey',
  iv: 'newVaultKeyIv',
  tag: 'newVaultKeyTag',
  binding: 'newVaultKeyBinding',
};
const CARRIERS: Carrier[] = [
  {
    name: 'register',
    current: registerSchema,
    recorded: register0232,
    rest: {
      email: 'a@example.com',
      authHash: 'h',
      kdfIterations: 600_000,
      kdfAlgorithm: 'PBKDF2-SHA256',
      encryptionVersion: 1,
    },
    fields: {
      wrapper: 'encryptedVaultKey',
      iv: 'vaultKeyIv',
      tag: 'vaultKeyTag',
      binding: 'vaultKeyBinding',
    },
  },
  {
    name: 'reset password',
    current: resetPasswordSchema,
    recorded: resetPassword0232,
    rest: { token: 't', email: 'a@example.com', newAuthHash: 'h' },
    fields: NEW_FIELDS,
  },
  {
    name: 'change password',
    current: changePasswordSchema,
    recorded: changePassword0232,
    rest: { currentAuthHash: 'h', newAuthHash: 'n', vaultKeyVersion: 0 },
    fields: NEW_FIELDS,
  },
  {
    name: 'rotate',
    current: bulkReEncryptSchema,
    recorded: bulkReEncrypt0232,
    rest: { authHash: 'h', items: [], folders: [], documents: [], vaultKeyVersion: 0 },
    fields: NEW_FIELDS,
  },
];

const unbound = ({ rest, fields }: Carrier): Record<string, unknown> => ({
  ...rest,
  [fields.wrapper]: 'w',
  [fields.iv]: 'plain-iv',
  [fields.tag]: 't',
});
const bound = ({ rest, fields }: Carrier): Record<string, unknown> => ({
  ...rest,
  [fields.wrapper]: 'w',
  [fields.tag]: 't',
  [fields.binding]: BINDING,
});

function issuesOf(parser: Parser, input: unknown): { path: string; message: string }[] {
  const result = parser.safeParse(input);
  return result.success
    ? []
    : result.error.issues.map((issue) => ({
        path: issue.path.map(String).join('.'),
        message: issue.message,
      }));
}

const pathsOf = (parser: Parser, input: unknown): string[] =>
  issuesOf(parser, input).map((issue) => issue.path);

describe.each(CARRIERS.map((carrier) => [carrier.name, carrier] as const))(
  'a %s request',
  (_name, carrier) => {
    const { current, recorded, fields } = carrier;

    it('carries an unbound wrapper as it always did, on both releases', () => {
      const body = unbound(carrier);
      const now = current.safeParse(body);
      expect(now).toMatchObject({ success: true, data: body });
      expect(recorded.safeParse(body)).toMatchObject({ success: true, data: body });
    });

    it('carries a bound wrapper with its IV inside the binding', () => {
      const body = bound(carrier);
      expect(current.safeParse(body)).toMatchObject({ success: true, data: body });
    });

    it('in the bound form is refused by a 0.23.2 server, which would have to drop the binding', () => {
      expect(pathsOf(recorded, bound(carrier))).toEqual([fields.iv]);
      // Why the IV had to move: beside a plain IV that server takes the wrapper and
      // drops the binding without a word.
      const beside = recorded.safeParse({ ...bound(carrier), [fields.iv]: 'plain-iv' });
      expect(beside.success).toBe(true);
      expect(beside).not.toHaveProperty(`data.${fields.binding}`);
    });

    it('names its IV exactly once: neither form, and both at once, are refused', () => {
      const { [fields.iv]: _iv, ...without } = unbound(carrier);
      expect(issuesOf(current, without)).toEqual([
        { path: fields.iv, message: 'A wrapped vault key must carry its IV' },
      ]);
      expect(issuesOf(current, { ...bound(carrier), [fields.iv]: 'plain-iv' })).toEqual([
        {
          path: fields.iv,
          message: 'A bound vault key carries its IV only inside its binding',
        },
      ]);
    });

    it.each([
      ['an epoch one character short', { ...BINDING, epochId: EPOCH.slice(1) }, 'epochId'],
      ['an epoch one character long', { ...BINDING, epochId: `${EPOCH}A` }, 'epochId'],
      ['an epoch outside base64url', { ...BINDING, epochId: `${EPOCH.slice(1)}+` }, 'epochId'],
      ['an epoch with a trailing newline', { ...BINDING, epochId: `${EPOCH}\n` }, 'epochId'],
      ['an epoch carrying the separator', { ...BINDING, epochId: 'legacy|3' }, 'epochId'],
      ['an epoch that only ends in the fixed one', { ...BINDING, epochId: 'a|legacy' }, 'epochId'],
      ['a negative generation', { ...BINDING, generation: -1 }, 'generation'],
      ['a fractional generation', { ...BINDING, generation: 1.5 }, 'generation'],
      ['an unsafe generation', { ...BINDING, generation: 2 ** 53 }, 'generation'],
      ['a generation as text', { ...BINDING, generation: '3' }, 'generation'],
      ['an empty IV', { ...BINDING, iv: '' }, 'iv'],
      ['an IV over 24 characters', { ...BINDING, iv: 'i'.repeat(25) }, 'iv'],
      ['no IV', { epochId: EPOCH, generation: 3 }, 'iv'],
    ])('refuses a binding with %s', (_case, binding, at) => {
      const paths = pathsOf(current, { ...bound(carrier), [fields.binding]: binding });
      expect(paths).toEqual([`${fields.binding}.${at}`]);
    });

    it.each([
      ['the epoch of accounts that never had one', { ...BINDING, epochId: 'legacy' }],
      ['generation zero', { ...BINDING, generation: 0 }],
      ['the largest safe generation', { ...BINDING, generation: Number.MAX_SAFE_INTEGER }],
      ['an IV of 24 characters', { ...BINDING, iv: 'i'.repeat(24) }],
    ])('accepts %s', (_case, binding) => {
      const body = { ...bound(carrier), [fields.binding]: binding };
      expect(current.safeParse(body)).toMatchObject({ success: true, data: body });
    });
  },
);

describe('a password change that carries an interrupted rotation’s wrapper', () => {
  const change = bound(CARRIERS[2]!);

  it('carries it bound, IV inside, independently of the live one', () => {
    const body = {
      ...change,
      newPendingEncryptedVaultKey: 'pw',
      newPendingVaultKeyTag: 'pt',
      newPendingVaultKeyBinding: { ...BINDING, generation: 4 },
    };
    expect(changePasswordSchema.safeParse(body)).toMatchObject({ success: true, data: body });
  });

  it('refuses the pending IV in both places', () => {
    const issues = pathsOf(changePasswordSchema, {
      ...change,
      newPendingEncryptedVaultKey: 'pw',
      newPendingVaultKeyIv: 'pi',
      newPendingVaultKeyTag: 'pt',
      newPendingVaultKeyBinding: BINDING,
    });
    expect(issues).toEqual(['newPendingVaultKeyIv']);
  });

  it('still leaves a partial pending wrapper to the handler, which refuses it with its remedy', () => {
    const body = { ...change, newPendingEncryptedVaultKey: 'pw' };
    expect(changePasswordSchema.safeParse(body)).toMatchObject({ success: true, data: body });
  });
});

describe('the format a client says it understands', () => {
  const DOORS: [string, Parser, Record<string, unknown>][] = [
    ['sign-in', loginSchema, { email: 'a@example.com', authHash: 'h', rememberMe: false }],
    ['the second factor', login2faSchema, { tempToken: 't', code: '123456' }],
    ['an unlock', verifyUnlockSchema, { authHash: 'h' }],
  ];

  it.each(DOORS)('reaches the handler at %s, and may be absent', (_name, schema, body) => {
    // Dropped as an unknown key, it would make every client look outdated.
    const sent = { ...body, vaultKeyFormat: 2 };
    expect(schema.safeParse(sent)).toEqual({ success: true, data: sent });
    expect(schema.safeParse(body)).toEqual({ success: true, data: body });
  });

  it.each(DOORS)('is 2 and nothing else at %s', (_name, schema, body) => {
    for (const vaultKeyFormat of [1, 3, '2', null, true]) {
      expect(pathsOf(schema, { ...body, vaultKeyFormat })).toEqual(['vaultKeyFormat']);
    }
  });
});

describe('the wrapper an unlock is answered with', () => {
  const answer = {
    encryptedVaultKey: 'w',
    vaultKeyIv: 'i',
    vaultKeyTag: 't',
    vaultKeyVersion: 2,
  };

  it('may name what it is bound to, and keeps its plain IV', () => {
    const boundAnswer = { ...answer, vaultKeyBinding: { epochId: EPOCH, generation: 3 } };
    expect(verifyUnlockResultSchema.safeParse(boundAnswer)).toEqual({
      success: true,
      data: boundAnswer,
    });
    expect(verifyUnlockResultSchema.safeParse(answer)).toEqual({ success: true, data: answer });
  });

  it('is refused whole when its binding is malformed: never read as an unbound one', () => {
    expect(
      pathsOf(verifyUnlockResultSchema, {
        ...answer,
        vaultKeyBinding: { epochId: 'short', generation: 3 },
      }),
    ).toEqual(['vaultKeyBinding.epochId']);
  });
});
