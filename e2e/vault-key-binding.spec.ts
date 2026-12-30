import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import {
  createNoteViaUI,
  expectVaultVisible,
  lockViaUi,
  registerAndSignInViaUI,
  signInViaUI,
  testDb,
  unlockVault,
} from './helpers';

/**
 * An account whose vault key is BOUND to an epoch and a generation, in a real browser.
 *
 * A bound wrapper is sealed with additional data and opens only with exactly that data,
 * so a reader that lost it would tell the owner their password is wrong. No client
 * creates one yet, so the wrapper is sealed again here, from the specification and not
 * through the app's code, and put into the database.
 *
 * What only this layer shows is the whole way round: the server's real answers, the real
 * derivation and the real file. The account has a backup password and NO backup copy of
 * the vault key (a rotation removes it), so the file's own wrapper is the only key in it.
 * That a restore opens that wrapper even when the account has moved on to another key is
 * `restore-every-key.test.tsx`'s: here the live key would open the rows as well.
 *
 * The second test is a server that answers with an EARLIER wrapper: this browser, with its
 * real storage, locks and lazily loaded chunk, refuses it until the person says why.
 */

/** Every password step is a real 600,000-iteration derivation. */
const TEST_TIMEOUT_MS = 600_000;
const STEP_TIMEOUT_MS = 120_000;
/** zxcvbn score >= 3 is required by the backup-encryption setup gate. */
const BACKUP_PASSWORD = 'correct horse battery staple';
const BINDING = { epochId: 'Ab-dEfGhIjKlMnOp_rStUv', generation: 3 };
const KEPT = 'Kept note';
const LOST = 'Lost note';

/**
 * Seals the account's stored vault key again, bound, and drops the backup's copy of it.
 * Answers the unbound wrapper it replaced, as an older database would still hold it.
 */
async function bindStoredVaultKey(
  email: string,
  password: string,
): Promise<Record<'encryptedVaultKey' | 'vaultKeyIv' | 'vaultKeyTag', string>> {
  const users = (await testDb()).collection('users');
  const user = await users.findOne({ email });
  const field = (name: string): Buffer => Buffer.from(String(user?.[name]), 'base64');

  const mek = pbkdf2Sync(password, email, 600_000, 64, 'sha256').subarray(0, 32);
  const opened = createDecipheriv('aes-256-gcm', mek, field('vaultKeyIv'));
  opened.setAuthTag(field('vaultKeyTag'));
  const vaultKey = Buffer.concat([opened.update(field('encryptedVaultKey')), opened.final()]);

  const iv = randomBytes(12);
  const sealed = createCipheriv('aes-256-gcm', mek, iv);
  sealed.setAAD(
    Buffer.from(`hvault/vault-key/v2|${BINDING.epochId}|${String(BINDING.generation)}`),
  );
  const encrypted = Buffer.concat([sealed.update(vaultKey), sealed.final()]);

  const { modifiedCount } = await users.updateOne(
    { email },
    {
      $set: {
        encryptedVaultKey: encrypted.toString('base64'),
        vaultKeyIv: iv.toString('base64'),
        vaultKeyTag: sealed.getAuthTag().toString('base64'),
        vaultKeyBinding: { ...BINDING, iv: iv.toString('base64') },
      },
      $unset: {
        'settings.backup.bwkEncryptedVaultKey': '',
        'settings.backup.bwkVaultKeyIv': '',
        'settings.backup.bwkVaultKeyTag': '',
      },
    },
  );
  expect(modifiedCount).toBe(1);
  return {
    encryptedVaultKey: String(user?.['encryptedVaultKey']),
    vaultKeyIv: String(user?.['vaultKeyIv']),
    vaultKeyTag: String(user?.['vaultKeyTag']),
  };
}

const noteNamed = (page: Page, name: string) =>
  page.getByTestId('vault-item-name').filter({ hasText: name });

/** The notes are listed, opened under the account's key, and no row failed to open. */
async function expectNotes(page: Page): Promise<void> {
  for (const name of [KEPT, LOST]) {
    await expect(noteNamed(page, name)).toBeVisible({ timeout: 60_000 });
  }
  await expect(page.getByTestId('decryption-failure-banner')).toHaveCount(0);
}

/** Settings, then the Backup Settings card: link clicks, so the vault stays open. */
async function goToBackupSettings(page: Page): Promise<void> {
  await page.getByRole('link', { name: 'Settings', exact: true }).click();
  await expect(page).toHaveURL(/\/settings$/);
  await page.getByRole('link', { name: 'Backup Settings' }).click();
  await expect(page).toHaveURL(/\/settings\/backup$/);
}

test('an account with a bound vault key signs in, unlocks, and restores its own backup', async ({
  browser,
  page,
}, testInfo) => {
  testInfo.setTimeout(TEST_TIMEOUT_MS);
  const { email, password } = await registerAndSignInViaUI(page);
  await createNoteViaUI(page, KEPT);
  await createNoteViaUI(page, LOST);
  await goToBackupSettings(page);
  await page.locator('#backup-password').fill(BACKUP_PASSWORD);
  await page.locator('#confirm-backup-password').fill(BACKUP_PASSWORD);
  await page.locator('#setup-master-password').fill(password);
  await page.getByRole('button', { name: 'Setup Encryption' }).click();
  await expect(page.getByText('Backup encryption configured')).toBeVisible({
    timeout: STEP_TIMEOUT_MS,
  });

  await bindStoredVaultKey(email, password);

  await test.step('the browser that was already signed in locks and unlocks', async () => {
    await page.getByRole('link', { name: 'Vault', exact: true }).click();
    await expect(page).toHaveURL(/\/vault$/);
    await lockViaUi(page);
    await unlockVault(page, password);
    await expectVaultVisible(page);
    await expectNotes(page);
  });

  const context = await browser.newContext();
  try {
    const other = await context.newPage();
    await test.step('another browser signs in, and opens the vault again after a reload', async () => {
      await signInViaUI(other, email, password);
      await expectNotes(other);
      await other.reload();
      await unlockVault(other, password);
      await expectVaultVisible(other);
      await expectNotes(other);
    });

    const file = testInfo.outputPath('bound-vault.enc');
    await test.step('it downloads a backup', async () => {
      await goToBackupSettings(other);
      await other.getByRole('button', { name: 'Download Latest' }).click();
      await other.getByPlaceholder('Backup password').fill(BACKUP_PASSWORD);
      const download = other.waitForEvent('download', { timeout: STEP_TIMEOUT_MS });
      await other.getByRole('button', { name: 'Download', exact: true }).click();
      await (await download).saveAs(file);
    });

    await test.step('and an entry lost since then comes back out of it', async () => {
      const db = await testDb();
      const user = await db.collection('users').findOne({ email });
      // Every row goes, so what is listed afterwards can only have come from the file.
      const { deletedCount } = await db.collection('vault_items').deleteMany({ userId: user?._id });
      expect(deletedCount).toBe(2);

      await other.getByRole('button', { name: 'Restore from File' }).click();
      await other.locator('input[type="file"]').setInputFiles(file);
      await other.locator('#restore-password').fill(BACKUP_PASSWORD);
      await other.getByRole('button', { name: 'Restore', exact: true }).click();
      await expect(other.getByText(/^Backup restored/)).toBeVisible({ timeout: STEP_TIMEOUT_MS });

      await other.reload();
      await unlockVault(other, password);
      await expect(other.getByRole('link', { name: 'Vault', exact: true })).toBeVisible({
        timeout: STEP_TIMEOUT_MS,
      });
      await other.getByRole('link', { name: 'Vault', exact: true }).click();
      await expectNotes(other);
    });
  } finally {
    await context.close();
  }
});

test('a browser refuses an earlier vault key until its owner says the server was restored', async ({
  page,
}, testInfo) => {
  testInfo.setTimeout(TEST_TIMEOUT_MS);
  const { email, password } = await registerAndSignInViaUI(page);
  await createNoteViaUI(page, KEPT);
  const earlier = await bindStoredVaultKey(email, password);

  await test.step('it accepts the bound key', async () => {
    await lockViaUi(page);
    await unlockVault(page, password);
    await expectVaultVisible(page);
    await expect(noteNamed(page, KEPT)).toBeVisible({ timeout: 60_000 });
  });

  const users = (await testDb()).collection('users');
  const { modifiedCount } = await users.updateOne(
    { email },
    { $set: earlier, $unset: { vaultKeyBinding: '' } },
  );
  expect(modifiedCount).toBe(1);

  // Every list the page asks for from here on: a refused key opens none.
  const listed: string[] = [];
  page.on('request', (request) => {
    if (/\/api\/v1\/(?:vault|folders|documents)/.test(request.url())) listed.push(request.url());
  });
  const refusal = page.getByText(/older vault key than this device has already used/);
  const offer = page.getByRole('button', { name: 'My server was restored from a backup' });

  await test.step('it refuses the one from before, and one click changes nothing', async () => {
    await lockViaUi(page);
    listed.length = 0;
    await unlockVault(page, password);
    await expect(refusal).toBeVisible({ timeout: STEP_TIMEOUT_MS });
    await offer.click();
    await page.getByRole('button', { name: 'Cancel', exact: true }).click();

    // Asked again with nothing on the screen from the first time.
    await page.reload();
    await unlockVault(page, password);
    await expect(refusal).toBeVisible({ timeout: STEP_TIMEOUT_MS });
    expect(listed).toEqual([]);
  });

  await test.step('it opens the vault once the restore is confirmed', async () => {
    await offer.click();
    await page.getByRole('button', { name: 'Yes, it was restored' }).click();
    await expect(page.getByText(/^Confirmed\. Enter your master password again/)).toBeVisible();
    await unlockVault(page, password);
    await expectVaultVisible(page);
    await expect(noteNamed(page, KEPT)).toBeVisible({ timeout: 60_000 });
  });
});
