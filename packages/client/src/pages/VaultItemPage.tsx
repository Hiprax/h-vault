import { useEffect, useRef, useState } from 'react';
import { useParams, Navigate, useNavigate } from 'react-router';
import { Loader2 } from 'lucide-react';
import { VaultItemDetail } from '../components/vault/VaultItemDetail';
import { VaultItemForm, useCustomFieldsLimit } from '../components/vault/VaultItemForm';
import { isUndecodableData } from '../lib/vaultData';
import { useViewLifetime } from '../hooks/useViewLifetime';
import { useVaultStore, type DecryptedVaultItem } from '../stores/vaultStore';

/**
 * One vault item, or its editor.
 *
 * One route element serves every item, so a browser-history jump can go straight
 * from one to another. The view is KEYED by the id for that reason: without the
 * key, an editor opened on one item would stay open on the next and save the
 * first item's values into it. What belongs to the whole vault stays out here,
 * so moving between items reads nothing again.
 */
export default function VaultItemPage() {
  const { id } = useParams<{ id: string }>();
  const items = useVaultStore((s) => s.items);
  const loading = useVaultStore((s) => s.loading);
  const fetchItems = useVaultStore((s) => s.fetchItems);
  const fetchTrashItems = useVaultStore((s) => s.fetchTrashItems);
  // Read here and handed to the editor, so the form itself issues no request.
  const customFieldsLimit = useCustomFieldsLimit();
  const initialFetchDone = useRef(false);

  // If items haven't loaded yet, try to fetch (only once to avoid infinite loop on empty vaults)
  useEffect(() => {
    if (items.length === 0 && !loading && !initialFetchDone.current) {
      initialFetchDone.current = true;
      // A refused or failed load leaves the page showing what it has.
      void fetchItems().catch(() => {
        /* the list stays as it was; the next walk retries */
      });
      void fetchTrashItems().catch(() => {
        /* the trash stays as it was; the next walk retries */
      });
    }
  }, [items.length, loading, fetchItems, fetchTrashItems]);

  if (!id) return <Navigate to="/vault" replace />;

  return <VaultItemView key={id} id={id} customFieldsLimit={customFieldsLimit} />;
}

/** Everything about one item id; a new id starts it afresh. */
function VaultItemView({ id, customFieldsLimit }: { id: string; customFieldsLimit: number }) {
  const navigate = useNavigate();
  const items = useVaultStore((s) => s.items);
  const trashItems = useVaultStore((s) => s.trashItems);
  const loading = useVaultStore((s) => s.loading);
  const fetchItems = useVaultStore((s) => s.fetchItems);
  // The item whose editor is open, held because the list can be read again under it
  // (the connection comes back, "Re-sync", a save on another item finishing late).
  // A re-read empties the list first, and an editor taken off the screen for that
  // moment would lose everything typed into it.
  const [edited, setEdited] = useState<DecryptedVaultItem | null>(null);
  const isShowing = useViewLifetime();

  // Search both regular and trash items
  const stored = items.find((i) => i.id === id) ?? trashItems.find((i) => i.id === id);
  const isTrashed = trashItems.some((i) => i.id === id);
  // The editor closes for good once the list is complete without the item, or shows it
  // trashed or unreadable: held any longer, a later re-read would open an editor nobody
  // asked for, on values that may have been replaced since.
  const closed = stored === undefined ? !loading : isTrashed || isUndecodableData(stored.data);
  if (edited !== null && closed) setEdited(null);
  const item = stored ?? (loading ? edited : null);

  // Still loading
  if (loading && !item) {
    return (
      <div className="flex items-center justify-center py-20">
        <Loader2 className="h-8 w-8 animate-spin text-[hsl(var(--primary))]" />
      </div>
    );
  }

  // Not found
  if (!item && !loading) {
    return (
      <div className="mx-auto max-w-md py-20 text-center">
        <h1 className="text-2xl font-bold text-[hsl(var(--foreground))]">Item Not Found</h1>
        <p className="mt-2 text-[hsl(var(--muted-foreground))]">
          The vault item you are looking for does not exist or has been deleted.
        </p>
        <button
          type="button"
          onClick={() => void navigate('/vault')}
          className="mt-4 rounded-md bg-[hsl(var(--primary))] px-4 py-2 text-sm font-medium text-[hsl(var(--primary-foreground))] hover:opacity-90 transition-opacity"
        >
          Back to Vault
        </button>
      </div>
    );
  }

  if (!item) return null;

  // The re-read after a save refreshes the offline copy of the vault (written by a
  // whole walk and nothing else). A refused or failed one leaves the list as it
  // was, with this row's edit applied.
  //
  // `fetchItems` joins a walk that is already running, and that one may have read this
  // row before the save. The store applies the save to it when it arrives, but the
  // offline copy would hold the old row, and a walk of several pages can miss a row
  // that a save moves to the front meanwhile. So the list is then read once more.
  const handleFormSaved = () => {
    setEdited(null);
    const mayBeStale = useVaultStore.getState().itemsLoading;
    const readAgain = () => (mayBeStale ? fetchItems() : undefined);
    void fetchItems()
      .then(readAgain, readAgain)
      .catch(() => {
        /* the store keeps the list; the next walk refreshes the offline copy */
      });
  };

  // Don't allow editing trashed items, and never hand an UNDECODABLE item to the
  // form. `VaultItemDetail` already disables its Edit button for one, so this is
  // the second of two independent guards: the form defaults every control from
  // `item.data`, which for such an item is only the placeholder wrapper, and one
  // Save would encrypt that over the item's real — and only — ciphertext.
  if (edited !== null && !isTrashed && !isUndecodableData(item.data)) {
    return (
      <div className="mx-auto max-w-2xl">
        <VaultItemForm
          item={item}
          titleLevel="h1"
          onSaved={handleFormSaved}
          onCancel={() => setEdited(null)}
          customFieldsLimit={customFieldsLimit}
          waitForListedItem
        />
      </div>
    );
  }

  return (
    <VaultItemDetail
      item={item}
      onEdit={() => setEdited(item)}
      isTrashed={isTrashed}
      isShowing={isShowing}
    />
  );
}
