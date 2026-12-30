import type { Types } from 'mongoose';
import { emailSchema } from '@hvault/shared';
import { config } from '../config/index.js';
import { User } from '../models/User.js';
import { recordJobAuditEntries } from '../services/auditService.js';
import { revokeDeviceProofs } from '../utils/deviceProofs.js';
import { errorMessage } from '../utils/logger.js';
import { endAllSessions } from '../utils/sessionRevocation.js';
import { revokeTrustedDevices } from '../utils/trustedDevices.js';
import { revokeTwoFactorChallenges } from '../utils/twoFactorChallenge.js';
import type { CliIo } from './cliIo.js';
import { withDatabase } from './withDatabase.js';

/**
 * `npm run end-sessions -w packages/server -- --email someone@example.com`, or `--all`
 * (inside the production image: `node packages/server/dist/cli/endSessions.js --all`).
 *
 * The operator's way to sign one account, or every account, out of every browser. New
 * JWT secrets do not do that: they end access tokens, while a session goes on through
 * its refresh cookie, a random value that is looked up by its hash. And a dump that is
 * put back brings back every session that was live when it was taken, revoked since or
 * not, which is why the restore runbook runs this before it starts the application.
 *
 * It therefore has to work on a database that is OLDER than this version, before any
 * migration has run: it reads nothing of an account but its id, and builds no index.
 */

const USAGE = [
  'Usage: end-sessions (--email <address> | --all)',
  '',
  'Signs one account, or every account, out of every browser: deletes its sessions, its',
  'trusted devices, its recognised browsers and its sign-ins waiting for a second factor.',
  'Accounts and vaults stay as they are.',
  '',
  'Through npm, put -- in front of the options, or npm keeps them for itself:',
  '  npm run end-sessions -w packages/server -- --all',
].join('\n');

/**
 * Whose sessions a command names: an address as typed, everybody, or `null` for
 * anything that is not exactly one of the three forms. Deliberately not a parser that
 * skips what it does not know: the wrong reading of a mistyped command signs out
 * everybody. No arguments at all is what npm leaves of `--email=a@b` without the `--`.
 */
function readTarget(argv: readonly string[]): { address: string } | 'everybody' | null {
  const [first, second] = argv;
  if (first === undefined || argv.length > 2) return null;
  if (argv.length === 2) return first === '--email' && second ? { address: second } : null;
  if (first === '--all') return 'everybody';
  const address = first.startsWith('--email=') ? first.slice('--email='.length) : '';
  return address ? { address } : null;
}

/** What was deleted, and the name the operator is given for it. */
type Deleted = Record<
  | 'Session records'
  | 'Trusted devices'
  | 'Recognised browsers'
  | 'Sign-ins waiting for a second factor',
  number
>;

/**
 * Ends one account's sessions and records that it was done. What can still turn into a
 * new session goes first, and the sessions last, so that a sign-in completed meanwhile
 * with one of them is ended too (a sign-in that has already passed its last check can
 * still store its session after that, as after "log out everywhere"). The sessions go
 * through the helper every other revocation uses, because a plain delete misses one that
 * is renewing at that moment.
 */
async function endAccount(userId: Types.ObjectId, deleted: Deleted): Promise<void> {
  deleted['Sign-ins waiting for a second factor'] += await revokeTwoFactorChallenges(userId);
  deleted['Trusted devices'] += await revokeTrustedDevices(userId);
  deleted['Recognised browsers'] += await revokeDeviceProofs(userId);
  deleted['Session records'] += await endAllSessions(userId);
  await recordJobAuditEntries([
    {
      userId: userId.toString(),
      action: 'session_revoke',
      metadata: { via: 'cli' },
      ipAddress: 'system',
      userAgent: 'system/end-sessions-command',
    },
  ]);
}

const accounts = (count: number): string => `${String(count)} account${count === 1 ? '' : 's'}`;

/**
 * Runs the command and returns its exit code: 0 on success and for `--help`, 1 for a
 * usage error, an address without an account, or a failure. After a failure it says how
 * far it came; running it again ends the rest.
 */
export async function runEndSessionsCli(argv: readonly string[], io: CliIo): Promise<number> {
  if (argv.length === 1 && (argv[0] === '--help' || argv[0] === '-h')) {
    io.log(USAGE);
    return 0;
  }
  const target = readTarget(argv);
  if (target === null) {
    io.error(USAGE);
    return 1;
  }

  let email: string | null = null;
  if (target !== 'everybody') {
    const parsed = emailSchema.safeParse(target.address);
    if (!parsed.success) {
      io.error(`Not an e-mail address: ${target.address}`);
      return 1;
    }
    email = parsed.data;
  }

  const deleted: Deleted = {
    'Session records': 0,
    'Trusted devices': 0,
    'Recognised browsers': 0,
    'Sign-ins waiting for a second factor': 0,
  };
  const counts = (): string[] =>
    Object.entries(deleted).map(([what, count]) => `  ${what}: ${String(count)}`);
  let found = 0;
  let finished = 0;

  try {
    return await withDatabase(
      async () => {
        // The ids are read once, at the start: whoever signs up or signs in after this
        // proves a password that the database holds now.
        const users = await User.find(email === null ? {} : { email }, '_id')
          .read('primary')
          .lean();
        if (email !== null && users.length === 0) {
          io.error(`No account has the address ${email}. No session was ended.`);
          return 1;
        }
        found = users.length;
        for (const { _id } of users) {
          await endAccount(_id, deleted);
          finished += 1;
        }
        io.log(`Ended every session of ${email ?? accounts(found)}.`);
        for (const line of counts()) io.log(line);
        io.log(
          'Pages that are open now keep working until their access token expires ' +
            `(JWT_ACCESS_EXPIRY=${config.JWT_ACCESS_EXPIRY}), unless JWT_ACCESS_SECRET changes too.`,
        );
        return 0;
      },
      { autoIndex: false, autoCreate: false },
    );
  } catch (err: unknown) {
    io.error(`Stopped by an error: ${errorMessage(err)}`);
    if (found === 0) {
      io.error('No session was ended.');
      return 1;
    }
    io.error(
      `Finished for ${String(finished)} of ${accounts(found)}. Deleted until then, at least:`,
    );
    for (const line of counts()) io.error(line);
    io.error('Run the same command again: what has ended stays ended.');
    return 1;
  }
}
