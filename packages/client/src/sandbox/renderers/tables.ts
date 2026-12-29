import type { Element, Root, RootContent } from 'hast';
import { HTML_PREVIEW_MAX_TABLE_WORK, MarkupLimitError } from './limits';

/**
 * What a browser spends on laying out the tables of a document, bounded before it does.
 *
 * A table is a GRID, and its cells can claim any part of it: 200 rows of one cell each
 * with `colspan=1000 rowspan=65534`, a file of 7 KB, held Firefox and WebKit for over
 * 40 s. One row of 3,000 cells above 3,000 rows of one does it without any attribute. So
 * neither the elements nor the two attributes say what a table costs; the grid does.
 *
 * The grid counted here has to be the one the browser makes, and for parts of a table that
 * stand in the wrong place it makes rows and cells of its own. Those are turned into plain
 * blocks first ({@link boundTables}), so that what is left has one reading.
 */

/** Where each part of a table may stand; anywhere else it is not one. */
const PARENTS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ['thead', new Set(['table'])],
  ['tbody', new Set(['table'])],
  ['tfoot', new Set(['table'])],
  ['tr', new Set(['table', 'thead', 'tbody', 'tfoot'])],
  ['td', new Set(['tr'])],
  ['th', new Set(['tr'])],
]);

/** Anything but HTML's own white space: a no-break space is text, and gets a cell. */
const NOT_WHITE_SPACE = /[^\t\n\f\r ]/;

/** The most columns a cell may span, whatever it asks for (HTML's own limit). */
const MAX_COLSPAN = 1_000;

/**
 * The weight of the cells that reach into a row from above.
 *
 * WebKit compares them with one another, for each row: about a hundred times what
 * Firefox spends on as many columns.
 */
const OPEN_CELL_WEIGHT = 100;

interface TableRow {
  /** Columns its own cells take. */
  columns: number;
  /** The cells that ask for more than one row, or for a number that is none. */
  readonly spanning: { readonly element: Element; readonly columns: number }[];
}

/** An attribute read as the browser reads it, or as MORE; `fallback` when it is no number. */
function spanOf(value: unknown, fallback: number): number {
  const number = Number.parseInt(String(value), 10);
  return number >= 0 ? number : fallback;
}

/**
 * Calls `part` for each element that belongs where it stands, and `other` once for each
 * run of anything else between them: the browser puts such a run into ONE row, or cell, of
 * its own. White space makes none.
 */
function eachPart(parent: Element, part: (element: Element) => void, other: () => void): void {
  let inRun = false;
  const isPart = (child: RootContent): child is Element =>
    child.type === 'element' && PARENTS.has(child.tagName);
  for (const child of parent.children) {
    if (isPart(child)) {
      inRun = false;
      part(child);
    } else if (!inRun && (child.type !== 'text' || NOT_WHITE_SPACE.test(child.value))) {
      inRun = true;
      other();
    }
  }
}

function rowOf(element: Element): TableRow {
  const row: TableRow = { columns: 0, spanning: [] };
  eachPart(
    element,
    (cell) => {
      const columns = Math.min(Math.max(spanOf(cell.properties.colSpan, 1), 1), MAX_COLSPAN);
      row.columns += columns;
      if (cell.properties.rowSpan !== undefined) row.spanning.push({ element: cell, columns });
    },
    () => (row.columns += 1),
  );
  return row;
}

/**
 * The rows of a table by group; those that stand in the table itself are groups too. A
 * written group without a row counts as one, because Firefox makes it as wide as the table.
 */
function rowGroups(table: Element): TableRow[][] {
  const groups: TableRow[][] = [];
  const collect = (parent: Element): void => {
    let rows: TableRow[] = [];
    groups.push(rows);
    eachPart(
      parent,
      (child) => {
        if (child.tagName === 'tr') {
          rows.push(rowOf(child));
        } else {
          collect(child);
          rows = [];
          groups.push(rows);
        }
      },
      () => rows.push({ columns: 1, spanning: [] }),
    );
    if (parent !== table && rows.length === 0) rows.push({ columns: 0, spanning: [] });
  };
  collect(table);
  return groups;
}

/**
 * What one table costs: the square of its columns for each row, plus the square of the
 * cells open from above, weighted. Measured in three browsers, on grids from one row of
 * 100,000 columns to 65,534 rows, the time followed these two and nothing else.
 *
 * Also cuts every `rowspan` to the rows left in its group, `0` ("all of them") included.
 * The browser cuts it there itself, but only after it has made room for the number written.
 */
function tableWork(table: Element): number {
  let count = 0;
  let widest = 0;
  let work = 0;
  for (const rows of rowGroups(table)) {
    count += rows.length;
    // What ends at each row, so that a cell is counted once and not once a row.
    const columnsEnd = new Map<number, number>();
    const cellsEnd = new Map<number, number>();
    let openColumns = 0;
    let openCells = 0;
    for (const [index, row] of rows.entries()) {
      openColumns -= columnsEnd.get(index) ?? 0;
      openCells -= cellsEnd.get(index) ?? 0;
      widest = Math.max(widest, openColumns + row.columns);
      work += OPEN_CELL_WEIGHT * openCells ** 2;

      const left = rows.length - index;
      for (const { element, columns } of row.spanning) {
        const asked = spanOf(element.properties.rowSpan, 1);
        const spanned = asked === 0 ? left : Math.min(asked, left);
        element.properties.rowSpan = spanned;
        const end = index + spanned;
        openColumns += columns;
        openCells += 1;
        columnsEnd.set(end, (columnsEnd.get(end) ?? 0) + columns);
        cellsEnd.set(end, (cellsEnd.get(end) ?? 0) + 1);
      }
    }
  }
  return work + count * widest ** 2;
}

/**
 * Refuses a document whose tables together would cost more than
 * {@link HTML_PREVIEW_MAX_TABLE_WORK}.
 *
 * For the SANITIZED tree, which is what the browser is given. There a part of a table can
 * stand anywhere below one: inside `<math>` or `<svg>` the parser leaves it where it was
 * written, and the sanitizer takes the `<math>` away. Such a part becomes a `<div>`, with
 * all it holds; an ordinary document has none, because the parser puts its tables right.
 *
 * @throws {MarkupLimitError} past the limit.
 */
export function boundTables(tree: Root): void {
  let work = 0;
  const visit = (parent: Root | Element): void => {
    const place = parent.type === 'element' ? parent.tagName : '';
    for (const child of parent.children) {
      if (child.type !== 'element') continue;
      if (PARENTS.get(child.tagName)?.has(place) === false) child.tagName = 'div';
      visit(child);
      if (child.tagName !== 'table') continue;
      work += tableWork(child);
      if (work > HTML_PREVIEW_MAX_TABLE_WORK) throw new MarkupLimitError();
    }
  };
  visit(tree);
}
