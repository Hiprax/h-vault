import { expect, test, type Page } from '@playwright/test';
import {
  createNoteViaUI,
  expectVaultVisible,
  lockViaUi,
  registerAndSignInViaUI,
  rotateVaultKeyViaUI,
  signInViaUI,
  testDb,
  unlockVault,
} from './helpers';

/**
 * An account whose vault key is BOUND to an epoch and a generation, in a real browser.
 *
 * A bound wrapper is sealed with additional data and opens only with exactly that data,
 * so a reader that lost it would tell the owner their password is wrong. The app seals
 * every key it stores that way; that what it sends is the specified form is
 * `zero-knowledge.spec.ts`'s.
 *
 * What only this layer shows is the whole way round: the server's real answers, the real
 * derivation and the real file. The account has a backup password and NO backup copy of
 * the vault key (a rotation removes it), so the file's own wrapper is the only key in it.
 * That a restore opens that wrapper even when the account has moved on to another key is
 * `restore-every-key.test.tsx`'s: here the live key would open the rows as well.
 *
 * The second test is a server put back to a day before a rotation: this browser, with its
 * real storage, locks and lazily loaded chunk, refuses it until the person says why.
 */

/** Every password step is a real 600,000-iteration derivation. */
const TEST_TIMEOUT_MS = 600_000;
const STEP_TIMEOUT_MS = 120_000;
/** zxcvbn score >= 3 is required by the backup-encryption setup gate. */
const BACKUP_PASSWORD = 'correct horse battery staple';
const KEPT = 'Kept note';
const LOST = 'Lost note';

/** Rotates the vault key from the vault page, which leaves the backup without a copy of it. */
async function rotate(page: Page, email: string, password: string): Promise<void> {
  await page.getByRole('link', { name: 'Settings', exact: true }).click();
  await rotateVaultKeyViaUI(page, password);
  const user = await (await testDb()).collection('users').findOne({ email });
  // The second key of the epoch the registration began.
  const binding = user?.['vaultKeyBinding'] as { epochId: string; generation: number; iv: string };
  expect(binding.epochId).toMatch(/^[A-Za-z0-9_-]{22}$/);
  expect(binding).toMatchObject({ generation: 1, iv: String(user?.['vaultKeyIv']) });
  expect(user?.['settings']).not.toHaveProperty('backup.bwkEncryptedVaultKey');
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

  await rotate(page, email, password);

  await test.step('the browser that rotated it locks and unlocks', async () => {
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
  const users = (await testDb()).collection('users');
  const items = (await testDb()).collection('vault_items');
  const earlier = (await users.findOne({ email }))!;
  const earlierItems = await items.find({ userId: earlier._id }).toArray();
  expect(earlierItems).toHaveLength(1);
  await rotate(page, email, password);

  await test.step('it accepts the new key', async () => {
    await page.getByRole('link', { name: 'Vault', exact: true }).click();
    await lockViaUi(page);
    await unlockVault(page, password);
    await expectVaultVisible(page);
    await expect(noteNamed(page, KEPT)).toBeVisible({ timeout: 60_000 });
  });

  // The account as it was before the rotation, key and entries, as a database backup holds
  // it. The same master password opens all of it.
  const { modifiedCount } = await users.replaceOne({ _id: earlier._id }, earlier);
  expect(modifiedCount).toBe(1);
  await items.deleteMany({ userId: earlier._id });
  await items.insertMany(earlierItems);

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
