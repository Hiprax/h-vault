import { identityDataSchema } from '@hvault/shared';
import { DELIVERY_NOTES_FIELD_NAME } from '../../export/portableItem';
import { rowsToRecords, toLowerKeyed, pick, pickCredential } from '../csv';
import { buildLogin, buildNote, makeItem, normalizeCustomFieldType } from '../itemBuilders';
import type { ParsedImportItem } from '../types';

/**
 * Bitwarden export parser — handles both the JSON export (`.json`) and the CSV
 * export. JSON is the richer format and preserves item types (login / secure
 * note / card / identity), URIs, TOTP, folders, and custom fields.
 */
export function parseBitwarden(text: string): ParsedImportItem[] {
  const trimmed = text.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return parseBitwardenJson(trimmed);
  }
  return parseBitwardenCsv(text);
}

interface BwField {
  name?: string;
  value?: string;
  type?: number;
}

// The `email`/`phone` fields on identityDataSchema carry strict refinements
// (zod's email regex; a phone regex that forbids letters). Validating a candidate
// against the SHARED field schema — rather than a looser local regex — is what
// makes the "fold into notes instead of sinking the whole identity" fallback
// below actually hold: a value the local check accepted but the schema rejects
// would otherwise fail `identityDataSchema.safeParse` in the encrypt step and
// drop the entire identity.
function identityFieldValid(field: 'email' | 'phone', value: string): boolean {
  return identityDataSchema.shape[field].safeParse(value).success;
}

function parseBitwardenJson(text: string): ParsedImportItem[] {
  const root = JSON.parse(text) as Record<string, unknown>;
  const rawItems = Array.isArray(root.items)
    ? (root.items as Record<string, unknown>[])
    : Array.isArray(root)
      ? (root as unknown as Record<string, unknown>[])
      : [];

  const folderMap = new Map<string, string>();
  for (const f of (root.folders as ({ id?: string; name?: string } | undefined)[] | undefined) ??
    []) {
    if (f?.id != null && typeof f.name === 'string') folderMap.set(f.id, f.name);
  }

  const items: ParsedImportItem[] = [];
  for (const it of rawItems) {
    const name = str(it.name);
    const favorite = Boolean(it.favorite);
    const folderId = str(it.folderId);
    const folderName = folderId ? folderMap.get(folderId) : undefined;
    const tags = folderName ? [folderName] : [];
    const notes = str(it.notes);
    const fields = (Array.isArray(it.fields) ? it.fields : []) as BwField[];

    switch (it.type) {
      case 1: {
        const login = (it.login ?? {}) as Record<string, unknown>;
        const uris = Array.isArray(login.uris)
          ? (login.uris as ({ uri?: string } | undefined)[]).map((u) => str(u?.uri)).filter(Boolean)
          : [];
        // A `fields` entry named "Backup Codes" (which this repo's own Bitwarden
        // export emits) is deliberately NOT hoisted back into `backupCodes`. The
        // costs are asymmetric: a wrong hoist would run a user's own free-text
        // field through a code parser and litter a security-critical list with
        // junk, whereas a missed hoist leaves the data fully visible as a hidden
        // custom field. Promoting it is the user's explicit call, not a guess.
        items.push(
          buildLogin({
            name,
            username: str(login.username),
            password: str(login.password),
            urls: uris,
            totp: str(login.totp),
            notes,
            customFields: fields,
            tags,
            favorite,
          }),
        );
        break;
      }
      case 3: {
        const card = (it.card ?? {}) as Record<string, unknown>;
        const data: Record<string, unknown> = {
          cardholderName: str(card.cardholderName),
          number: str(card.number),
          expMonth: str(card.expMonth),
          expYear: str(card.expYear),
          cvv: str(card.code),
        };
        const brand = str(card.brand);
        if (brand) data.brand = brand;
        // Fields import as fields, typed, as a login's and an identity's do. They
        // used to be folded into the notes, which wrote a hidden value in clear.
        const cf = mapCustomFields(fields);
        if (cf.length > 0) data.customFields = cf;
        if (notes) data.notes = notes;
        items.push(makeItem('card', name, data, { tags, favorite }));
        break;
      }
      case 4: {
        const id = (it.identity ?? {}) as Record<string, unknown>;
        // Bitwarden's address1/address2/address3 are the WHATWG address-line1/2/3
        // peers, and H-Vault now has two street lines of its own. Map line 1 to
        // `street` and fold lines 2 and 3 into `street2` rather than joining all
        // three into `street`: the export writes street→address1 and
        // street2→address2, so the old single-field join could not round-trip a
        // two-line address. A source `address3` (rare) is appended to line 2, where
        // a "c/o" or building name belongs; the only cost is that a
        // Bitwarden→H-Vault→Bitwarden trip normalizes lines 2 and 3 into one line 2.
        //
        // Bounds are applied downstream by makeItem → clampNotesAndFields →
        // clampAddress, so no unbounded source line can sink the whole identity.
        const street = str(id.address1);
        const street2 = [str(id.address2), str(id.address3)].filter(Boolean).join(', ');
        const data: Record<string, unknown> = {
          firstName: str(id.firstName),
          lastName: str(id.lastName),
        };
        // Delivery notes are hoisted back out of the `fields` entry the export puts
        // them in, and this IS a name match, deliberately unlike a login's recovery
        // codes.
        //
        // The no-hoist rule for codes exists because a wrong hoist would run a user's
        // own free-text field through a strict code parser and litter a
        // security-critical list with junk. Neither half applies here: there is no
        // parser, and the destination is itself a free-text field, so the worst a
        // false positive can do is put a field literally named "Delivery Notes" into
        // the delivery-notes field. It also puts the value where it BELONGS: a
        // round-tripped delivery note read back into the address is the field the user
        // typed it into, whereas one left in `customFields` would sit in a generic
        // list. (The identity view and form do now render custom fields, so a
        // non-hoisted value would at least be visible — but that is a reason the
        // no-hoist rule for codes is safe, not a reason to stop hoisting these.)
        const deliveryNotes = deliveryNotesFromFields(fields);
        if (
          street ||
          street2 ||
          deliveryNotes ||
          str(id.city) ||
          str(id.state) ||
          str(id.postalCode) ||
          str(id.country)
        ) {
          data.address = {
            street,
            street2,
            city: str(id.city),
            state: str(id.state),
            zip: str(id.postalCode),
            country: str(id.country),
            ...(deliveryNotes ? { deliveryNotes } : {}),
          };
        }
        const company = str(id.company);
        if (company) data.company = company;
        const ssn = str(id.ssn);
        if (ssn) data.ssn = ssn;
        const passport = str(id.passportNumber);
        if (passport) data.passport = passport;

        // Bitwarden's identity object carries several fields the vault's
        // identityDataSchema has no home for — `title`, `middleName`, `username`
        // and `licenseNumber`. Rather than drop them (silent data loss), fold each
        // into notes under a clear label, mirroring the email/phone fallback below.
        let extraNote = '';
        const title = str(id.title);
        if (title) extraNote += `Title: ${title}\n`;
        const middleName = str(id.middleName);
        if (middleName) extraNote += `Middle name: ${middleName}\n`;
        const identityUsername = str(id.username);
        if (identityUsername) extraNote += `Username: ${identityUsername}\n`;
        const licenseNumber = str(id.licenseNumber);
        if (licenseNumber) extraNote += `License number: ${licenseNumber}\n`;

        // email/phone have strict shared validators; only set them when they look
        // valid, otherwise fold them into notes so a malformed value never sinks
        // the whole identity.
        const email = str(id.email);
        if (email && identityFieldValid('email', email)) data.email = email;
        else if (email) extraNote += `Email: ${email}\n`;
        const phone = str(id.phone);
        if (phone && identityFieldValid('phone', phone)) data.phone = phone;
        else if (phone) extraNote += `Phone: ${phone}\n`;

        // The hoisted entry is excluded so the value lands in exactly one place
        // instead of being duplicated into a custom field the identity UI cannot show.
        const cf = mapCustomFields(fields.filter((f) => !isDeliveryNotesField(f)));
        if (cf.length > 0) data.customFields = cf;
        const combinedNotes = [notes, extraNote.trim()].filter(Boolean).join('\n\n');
        if (combinedNotes) data.notes = combinedNotes;

        const derivedName = name || [str(id.firstName), str(id.lastName)].filter(Boolean).join(' ');
        items.push(makeItem('identity', derivedName, data, { tags, favorite }));
        break;
      }
      case 5: {
        // SSH key (Bitwarden `sshKey`: { privateKey, publicKey, keyFingerprint }).
        // H-Vault has no SSH item type. Without an explicit case this fell through
        // to the note branch, which read only `notes` and `fields` and dropped the
        // key entirely. It is imported as a `login`, carrying every key part in a
        // clearly-labelled custom field (the private key masked as `hidden`), with
        // the item's own Bitwarden fields and notes alongside.
        //
        // A note can hold custom fields too since 0.18.0, but SSH keys stay logins
        // on purpose: an item's import identity includes its type, so moving them
        // would make every SSH key imported before then a different item, and
        // re-importing the same export would duplicate each one.
        const sshKey = (it.sshKey ?? {}) as Record<string, unknown>;
        const sshFields: BwField[] = [];
        const privateKey = str(sshKey.privateKey);
        if (privateKey) sshFields.push({ name: 'SSH Private Key', value: privateKey, type: 1 });
        const publicKey = str(sshKey.publicKey);
        if (publicKey) sshFields.push({ name: 'SSH Public Key', value: publicKey, type: 0 });
        const fingerprint = str(sshKey.keyFingerprint);
        if (fingerprint)
          sshFields.push({ name: 'SSH Key Fingerprint', value: fingerprint, type: 0 });
        items.push(
          buildLogin({
            name,
            notes,
            customFields: [...sshFields, ...fields],
            tags,
            favorite,
          }),
        );
        break;
      }
      default: {
        // type 2 (secure note) and any unknown type → note, its fields as fields.
        // `buildNote` clamps them as `buildLogin` does, so a hidden one is never
        // written into the content.
        items.push(buildNote({ name, content: notes, customFields: fields, tags, favorite }));
        break;
      }
    }
  }
  return items;
}

function parseBitwardenCsv(text: string): ParsedImportItem[] {
  const { records } = rowsToRecords(text);
  const items: ParsedImportItem[] = [];
  for (const rec of records) {
    const lc = toLowerKeyed(rec);
    const type = pick(lc, 'type').toLowerCase();
    const name = pick(lc, 'name');
    const notes = pick(lc, 'notes');
    const folder = pick(lc, 'folder');
    const favorite = pick(lc, 'favorite') === '1';
    const fieldsBlob = pick(lc, 'fields');
    const tags = folder ? [folder] : [];
    const combinedNotes = [notes, fieldsBlob].filter(Boolean).join('\n\n');

    if (type === 'note') {
      if (!name && !combinedNotes) continue;
      items.push(buildNote({ name, content: combinedNotes, tags, favorite }));
      continue;
    }

    const uriBlob = pick(lc, 'login_uri', 'login_uris');
    const urls = uriBlob
      ? uriBlob
          .split(',')
          .map((u) => u.trim())
          .filter(Boolean)
      : [];
    const username = pickCredential(lc, 'login_username');
    const password = pickCredential(lc, 'login_password');
    const totp = pick(lc, 'login_totp');
    if (!name && !username && !password && urls.length === 0 && !combinedNotes) continue;
    items.push({
      ...buildLogin({ name, urls, username, password, totp, notes: combinedNotes, tags, favorite }),
    });
  }
  return items;
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '';
}

/** True for the `fields` entry an identity's delivery notes travel in. */
function isDeliveryNotesField(f: BwField): boolean {
  return (f.name ?? '').trim().toLowerCase() === DELIVERY_NOTES_FIELD_NAME.toLowerCase();
}

/**
 * The delivery-notes value carried in a `fields` entry, or `''`.
 *
 * Bitwarden has no delivery-instructions field, so the export promotes the value to
 * a custom field; this reads it back so the round trip returns it to the address it
 * came from instead of leaving it somewhere the identity UI cannot show.
 */
function deliveryNotesFromFields(fields: BwField[]): string {
  return str(fields.find(isDeliveryNotesField)?.value).trim();
}

function mapCustomFields(
  fields: BwField[],
): { name: string; value: string; type: 'text' | 'hidden' | 'boolean' }[] {
  return fields
    .filter((f) => typeof f.name === 'string' && f.name.trim())
    .map((f) => ({
      name: (f.name ?? '').trim(),
      value: str(f.value),
      type: normalizeCustomFieldType(f.type),
    }));
}
