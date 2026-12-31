/**
 * Loads the modules the Settings page fetches on demand, for a test file's
 * `beforeAll`: all but the vault API and the strength library, which the files
 * that use this mock.
 *
 * The page renders a spinner until such a module arrives, and a test that then
 * waits with `findBy…` or `waitFor` gives it one second. How long the first load
 * takes depends on how busy the machine is, so the first test in a file to need
 * one failed under load while the rest passed. Awaiting the modules themselves
 * leaves only the page's own work inside that second.
 */
export async function loadSettingsLazyModules(): Promise<void> {
  await Promise.all([
    import('../src/components/settings/SettingsHelp'),
    import('../src/components/settings/ImportLimitSummary'),
    import('../src/components/ui/InfoTipPanel'),
    import('../src/services/crypto/vaultKeyFloor'),
    import('../src/services/export/nativeExport'),
    import('../src/services/import/customFieldsLimit'),
    import('../src/services/vault/rotationRequest'),
  ]);
}
