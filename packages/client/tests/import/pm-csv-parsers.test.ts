import { describe, it, expect } from 'vitest';
import { parseImportData, detectCsvFormat } from '../../src/services/import';
import { computeItemIdentity } from '../../src/services/import/identity';
import { describeExactCredentialCells, FIXTURE_URL } from './credentialCells';

describe('LastPass CSV', () => {
  const csv =
    'url,username,password,totp,extra,name,grouping,fav\n' +
    'https://example.com,alice,pw1,JBSWY3DPEHPK3PXP,my notes,Example,Work\\Sites,1\n' +
    'http://sn,,,,"Secret body text",My Secure Note,Personal,0';

  it('parses logins with totp, grouping→tag, fav→favorite', () => {
    const { items } = parseImportData('lastpass', csv);
    expect(items).toHaveLength(2);
    const loginItem = items[0]!;
    expect(loginItem.itemType).toBe('login');
    expect(loginItem.name).toBe('Example');
    expect(loginItem.favorite).toBe(true);
    expect(loginItem.tags).toEqual(['Sites']); // last path segment
    expect(loginItem.data.totp).toBe('JBSWY3DPEHPK3PXP');
    expect(loginItem.data.notes).toBe('my notes');
  });

  it('maps the http://sn sentinel to a secure note', () => {
    const { items } = parseImportData('lastpass', csv);
    const note = items[1]!;
    expect(note.itemType).toBe('note');
    expect(note.name).toBe('My Secure Note');
    expect(note.data.content).toBe('Secret body text');
    expect(note.tags).toEqual(['Personal']);
  });

  it('is auto-detected', () => {
    expect(detectCsvFormat(csv)).toBe('lastpass');
  });
});

describe('KeePass 2.x CSV', () => {
  const csv =
    '"Group","Title","Username","Password","URL","Notes"\n' +
    '"Root/Internet","GitHub","octocat","hunter2","https://github.com","note text"';

  it('parses a login and maps the group last-segment to a tag', () => {
    const { items } = parseImportData('keepass', csv);
    expect(items).toHaveLength(1);
    const item = items[0]!;
    expect(item.itemType).toBe('login');
    expect(item.name).toBe('GitHub');
    expect(item.tags).toEqual(['Internet']);
    expect(item.data.username).toBe('octocat');
    expect(item.data.notes).toBe('note text');
    expect(item.data.uris).toEqual([{ uri: 'https://github.com', match: 'domain' }]);
  });

  it('is auto-detected', () => {
    expect(detectCsvFormat(csv)).toBe('keepass');
  });
});

describe('1Password CSV', () => {
  const csv =
    'title,website,username,password,otpauth,notes,tags\n' +
    'My Login,https://example.com,alice,pw,otpauth://totp/x?secret=ABC,some notes,"work,personal"';

  it('parses a login with totp and tags', () => {
    const { items } = parseImportData('onepassword', csv);
    expect(items).toHaveLength(1);
    const item = items[0]!;
    expect(item.name).toBe('My Login');
    expect(item.tags).toEqual(['work', 'personal']);
    expect(item.data.totp).toBe('otpauth://totp/x?secret=ABC');
  });
});

describe('Generic CSV with column mapping', () => {
  it('maps user columns and derives name from URL + username when name is unmapped', () => {
    const csv = 'Website,Login,Secret\nhttps://foo.com,user@foo.com,p@ss';
    const mapping = { Website: 'url', Login: 'username', Secret: 'password' };
    const { items } = parseImportData('csv', csv, mapping);
    expect(items).toHaveLength(1);
    const item = items[0]!;
    expect(item.itemType).toBe('login');
    // Derived from the URL host, with the username appended so several accounts
    // on one site do not all land under the same name.
    expect(item.name).toBe('foo.com (user@foo.com)');
    expect(item.data.username).toBe('user@foo.com');
    expect(item.data.password).toBe('p@ss');
  });

  it('leaves a mapped name column verbatim, username or not', () => {
    // Only a DERIVED name is disambiguated; a title the source supplied is the
    // user's own label and is never rewritten.
    const csv = 'Title,Website,Login\nWork Google,https://accounts.google.com,alice@example.com';
    const { items } = parseImportData('csv', csv, {
      Title: 'name',
      Website: 'url',
      Login: 'username',
    });
    expect(items[0]?.name).toBe('Work Google');
  });

  it('names an unsafe-scheme row from its host but keys it on exact content', async () => {
    // The realistic member of the "host-NAMED but exact-content-KEYED" class: a
    // mobile export's `android://` URI. `toUriEntry` drops it from `uris`, so the
    // strict `normalizeHost` has nothing to read and the row falls back to
    // exact-content matching — while the permissive `hostFromUrl` still names it.
    // Appending the username therefore moves this row's key, which splits it from
    // a copy imported before the rename rather than merging it with anything: a
    // visible duplicate, never a silent overwrite of a different account.
    const csv = 'URL,User\nandroid://com.example,alice';
    const { items } = parseImportData('csv', csv, { URL: 'url', User: 'username' });
    const item = items[0]!;

    expect(item.name).toBe('com.example (alice)');
    expect(item.data.uris).toEqual([]);
    const key = await computeItemIdentity(item);
    expect(key).toMatch(/^login\u0000[0-9a-f]{64}$/);
    expect(key).not.toBe(await computeItemIdentity({ ...item, name: 'com.example' }));
  });

  it('drops unsafe-scheme URLs but keeps the item (preserved in notes)', () => {
    const csv = 'Name,URL,User\nApp,android://com.example,alice';
    const mapping = { Name: 'name', URL: 'url', User: 'username' };
    const { items } = parseImportData('csv', csv, mapping);
    expect(items).toHaveLength(1);
    expect(items[0]?.data.uris).toEqual([]);
    expect(String(items[0]?.data.notes)).toContain('android://com.example');
  });

  it('maps a folder column to a tag', () => {
    const csv = 'name,folder\nItem,Finance';
    const { items } = parseImportData('csv', csv, { name: 'name', folder: 'folder' });
    expect(items[0]?.tags).toEqual(['Finance']);
  });
});

// ---------------------------------------------------------------------------
// Generic CSV: the 2FA recovery-codes target
// ---------------------------------------------------------------------------

describe('generic CSV backup-codes mapping', () => {
  it('splits a mapped cell into individual codes', () => {
    const csv = 'Site,User,Secret,Recovery\nGitHub,alice,pw,"aaaa-1111 bbbb-2222 cccc-3333"';
    const { items } = parseImportData('csv', csv, {
      Site: 'name',
      User: 'username',
      Secret: 'password',
      Recovery: 'backupCodes',
    });
    expect(items[0]?.data.backupCodes).toEqual(['aaaa-1111', 'bbbb-2222', 'cccc-3333']);
  });

  it('reads a comma-separated cell', () => {
    const csv = 'Site,Recovery\nGitHub,"aaaa-1111, bbbb-2222"';
    const { items } = parseImportData('csv', csv, { Site: 'name', Recovery: 'backupCodes' });
    expect(items[0]?.data.backupCodes).toEqual(['aaaa-1111', 'bbbb-2222']);
  });

  it('reads a multi-line quoted cell', () => {
    const csv = 'Site,Recovery\nGitHub,"aaaa-1111\nbbbb-2222"';
    const { items } = parseImportData('csv', csv, { Site: 'name', Recovery: 'backupCodes' });
    expect(items[0]?.data.backupCodes).toEqual(['aaaa-1111', 'bbbb-2222']);
  });

  it('stores nothing at all when the cell is not a code list', () => {
    // Better to leave a security-critical list empty than to fill it with junk.
    const csv = 'Site,Recovery\nGitHub,"stored on paper; ask Bob!"';
    const { items } = parseImportData('csv', csv, { Site: 'name', Recovery: 'backupCodes' });
    expect(items).toHaveLength(1);
    expect('backupCodes' in (items[0]?.data ?? {})).toBe(false);
  });

  it('reports an unreadable cell in the notes rather than dropping it in silence', () => {
    // An import that says it succeeded while quietly discarding every recovery code
    // is the worst outcome; `omittedCount` counts whole items and can never say it.
    const csv = 'Site,Recovery\nGitHub,"stored on paper; ask Bob!"';
    const { items } = parseImportData('csv', csv, { Site: 'name', Recovery: 'backupCodes' });
    const notes = String(items[0]?.data.notes ?? '');
    expect(notes).toContain('could not be read as a list of codes');
    // The note names no cell content, so it is safe everywhere notes travel.
    expect(notes).not.toContain('ask Bob');
  });

  it('says nothing extra when the cell parsed cleanly', () => {
    const csv = 'Site,Recovery\nGitHub,"aaaa-1111 bbbb-2222"';
    const { items } = parseImportData('csv', csv, { Site: 'name', Recovery: 'backupCodes' });
    expect('notes' in (items[0]?.data ?? {})).toBe(false);
  });

  it('cannot tell bare prose from codes, which is why the form previews the count', () => {
    // A known and documented limit of any character-class rule: every word here is a
    // structurally valid code. The import UI's mapping preview and the item form's
    // "N codes found" count are what surface this, not the parser.
    const csv = 'Site,Recovery\nGitHub,"ask Bob"';
    const { items } = parseImportData('csv', csv, { Site: 'name', Recovery: 'backupCodes' });
    expect(items[0]?.data.backupCodes).toEqual(['ask', 'Bob']);
  });

  it('ignores the column when it is not mapped', () => {
    const csv = 'Site,Recovery\nGitHub,aaaa-1111';
    const { items } = parseImportData('csv', csv, { Site: 'name' });
    expect(items).toHaveLength(1);
    expect('backupCodes' in (items[0]?.data ?? {})).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Credential cells: imported exactly, white space included
// ---------------------------------------------------------------------------

describeExactCredentialCells({
  format: 'lastpass',
  headers: ['url', 'username', 'password', 'totp', 'extra', 'name', 'grouping', 'fav'],
  username: 'username',
  password: 'password',
  cells: { url: FIXTURE_URL, name: 'Example', totp: '   ', fav: '0' },
  nameFor: () => 'Example',
});

describeExactCredentialCells({
  format: 'keepass',
  headers: ['Group', 'Title', 'Username', 'Password', 'URL', 'Notes', 'TOTP'],
  username: 'Username',
  password: 'Password',
  cells: { URL: FIXTURE_URL, Title: 'Example', TOTP: '   ' },
  nameFor: () => 'Example',
});

// The other spelling of the username column.
describeExactCredentialCells({
  format: 'keepass',
  headers: ['Title', 'User Name', 'Password', 'URL'],
  username: 'User Name',
  password: 'Password',
  cells: { URL: FIXTURE_URL, Title: 'Example' },
  nameFor: () => 'Example',
});

describeExactCredentialCells({
  format: 'onepassword',
  headers: ['title', 'website', 'username', 'password', 'otpauth', 'notes', 'tags'],
  username: 'username',
  password: 'password',
  cells: { website: FIXTURE_URL, title: 'Example', otpauth: '   ' },
  nameFor: () => 'Example',
});

describe('KeePass CSV: two username columns', () => {
  const usernameOf = (first: string) =>
    parseImportData(
      'keepass',
      `Title,Username,User Name,Password\nExample,"${first}",bob,pw`,
    ).items.map((item) => item.data.username);

  it('takes a white-space cell in the first over the second, and an empty one never', () => {
    expect(usernameOf('   ')).toEqual(['   ']);
    expect(usernameOf('')).toEqual(['bob']);
  });
});

describe('Generic CSV: credential targets are exact, the others skip blank cells', () => {
  const parseMapped = (csv: string, mapping: Record<string, string>) =>
    parseImportData('csv', csv, mapping).items;

  it.each(['username', 'password'])(
    'takes the first %s column that is not empty, white space included',
    (target) => {
      const mapping = { Site: 'name', One: target, Two: target };
      const csv = 'Site,One,Two\nA,"   ",later\nB,,later\nC,"\t",\nD," pad ",later';

      const items = parseMapped(csv, mapping);
      expect(items.map((item) => item.data[target])).toEqual(['   ', 'later', '\t', ' pad ']);
      // The other credential was not mapped, and nothing reached the notes.
      const other = target === 'username' ? 'password' : 'username';
      expect(items.map((item) => item.data[other])).toEqual(['', '', '', '']);
      expect(items.every((item) => !('notes' in item.data))).toBe(true);
    },
  );

  it('still falls past a blank cell for every target that is not a credential', () => {
    const mapping = {
      N1: 'name',
      N2: 'name',
      C1: 'notes',
      C2: 'notes',
      T1: 'totp',
      T2: 'totp',
      F1: 'folder',
      F2: 'folder',
      U1: 'url',
    };
    const csv =
      'N1,N2,C1,C2,T1,T2,F1,F2,U1\n"  ",Real,"  ",note,"  ",JBSWY3DPEHPK3PXP,"  ",Work,"  "';

    const items = parseMapped(csv, mapping);
    expect(items).toHaveLength(1);
    expect(items[0]?.name).toBe('Real');
    expect(items[0]?.tags).toEqual(['Work']);
    expect(items[0]?.data).toEqual({
      username: '',
      password: '',
      uris: [],
      totp: 'JBSWY3DPEHPK3PXP',
      notes: 'note',
    });
  });

  it('imports a row whose only content is a white-space password, and skips a blank one', () => {
    const csv = 'Site,Secret\n,"   "\n"   ",\n,';
    const items = parseMapped(csv, { Site: 'name', Secret: 'password' });
    expect(items.map((item) => item.data.password)).toEqual(['   ']);
    expect(items[0]?.name).toBe('Untitled login');
  });

  it('ignores a __proto__ column mapped to a credential', () => {
    // It resolves to Object.prototype, which is not an empty string either.
    const mapping = JSON.parse('{"__proto__":"password","User":"username"}') as Record<
      string,
      string
    >;
    const items = parseMapped('__proto__,User\nignored,alice', mapping);
    expect(items).toHaveLength(1);
    expect(items[0]?.data.password).toBe('');
    expect(items[0]?.data.username).toBe('alice');
  });
});
