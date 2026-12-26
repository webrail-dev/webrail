import type { loadPage } from "./bounded-dom.js";

type Dom = ReturnType<typeof loadPage>;
type Found = ReturnType<Dom>;

/** What a page writes over its columns says which of them is meant, whatever its place in the next table. */
export interface Column {
  name: string;
  /** How many columns the table had, to tell a column that goes by another name now from one that is not there. */
  of: number;
}

const MOST = 80;
const textOf = (cell: Found): string => cell.text().replace(/\s+/g, " ").trim().replace(/\s*:$/, "");
const same = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();
const spanOf = (cell: Found): number => Math.min(MOST, Math.max(1, Number(cell.attr("colspan")) || 1));

/** The cells of a line, one for each column, so that a wide one stands there more than once. */
function cellsOf($: Dom, row: Found): Found[] {
  const cells: Found[] = [];
  row.children("td,th").each((_i, node) => {
    if (cells.length >= MOST) return false;
    const cell = $(node);
    for (let n = spanOf(cell); n > 0 && cells.length < MOST; n--) cells.push(cell);
    return undefined;
  });
  return cells;
}

/** What stands over each column. Null when the page does not say it, or when a cell reaches over several lines. */
function namesOver($: Dom, table: Found): string[] | null {
  const isOwn = (node: unknown) => $(node as never).closest("table").get(0) === table.get(0);
  if (table.find("[rowspan]").toArray().some((node) => isOwn(node) && Number($(node).attr("rowspan")) > 1)) return null;
  const inHead = table.children("thead").children("tr").toArray();
  const first = table.find("tr").toArray().find(isOwn);
  const isHead = (node: unknown) => $(node as never).children("th").length > 1 && $(node as never).children("td").length === 0;
  const row = inHead.at(-1) ?? (first && isHead(first) ? first : undefined);
  if (!row) return null;
  const names = cellsOf($, $(row)).map(textOf);
  return names.length > 1 ? names : null;
}

const CELL_RE = /^(.*?)(?:^|[\s>])((?:td|th)(?![\w-])[^\s>]*)\s*((?:>\s*)?[^>]*(?:>.*)?)$/s;
/** A place that counts cells: what leads to the line, and what comes inside of the cell. */
function partsOf(selector: string): { toRow: string; inCell: string } | null {
  if (/[,+~]/.test(selector)) return null;
  let toRow = "";
  let rest = selector.trim();
  let counts = false;
  for (let found = CELL_RE.exec(rest); found; found = CELL_RE.exec(rest)) {
    toRow = `${toRow} ${found[1]}`.trim();
    counts = /:(?:nth|first|last)-/.test(found[2]!);
    rest = found[3]!.trim();
    if (!/(?:^|[\s>])(?:td|th)(?![\w-])/.test(rest)) break;
    toRow = `${toRow} ${found[2]}`.trim();
  }
  return counts ? { toRow: toRow.replace(/\s*>\s*$/, ""), inCell: rest } : null;
}

/** The column that the page names over a value, when its place only counts cells and all entries say the same. */
export function columnOver($: Dom, rows: Found[], selector: string): Column | undefined {
  if (!partsOf(selector)) return undefined;
  let column: Column | undefined;
  const known = new Map<unknown, string[] | null>();
  for (const row of rows) {
    const cell = row.find(selector).first().closest("td,th");
    if (cell.length === 0) continue;
    const table = cell.closest("table");
    if (!known.has(table.get(0))) known.set(table.get(0), namesOver($, table));
    const names = known.get(table.get(0));
    const at = cellsOf($, cell.closest("tr")).findIndex((one) => one.get(0) === cell.get(0));
    const name = names?.[at];
    if (!names || !name || name.length > MOST || names.filter((one) => same(one, name)).length !== 1) return undefined;
    if (column && (!same(column.name, name) || column.of !== names.length)) return undefined;
    column = { name, of: names.length };
  }
  return column;
}

export type NamesKnown = Map<unknown, string[] | null>;
/**
 * The place of a value in this table: under the name that stood over it when it was learned. `null` when this table has no
 * such column, and then what stands at the counted place is something else. Undefined when the page does not tell, so that
 * the counted place holds.
 */
export function underColumn($: Dom, entry: Found, selector: string, column: Column, known: NamesKnown): Found | null | undefined {
  const parts = partsOf(selector);
  if (!parts) return undefined;
  const counted = entry.find(selector).first();
  const row = counted.length > 0 ? counted.closest("td,th").closest("tr") : (parts.toRow ? entry.find(parts.toRow).first() : entry).closest("tr");
  const table = row.closest("table");
  if (table.length === 0) return undefined;
  if (!known.has(table.get(0))) known.set(table.get(0), namesOver($, table));
  const names = known.get(table.get(0));
  if (!names) return undefined;
  const at = names.findIndex((name) => same(name, column.name));
  if (at < 0) return names.length === column.of ? undefined : null;
  if (names.filter((name) => same(name, column.name)).length !== 1) return undefined;
  const cell = cellsOf($, row)[at];
  if (!cell) return null;
  const inside = parts.inCell ? cell.find(parts.inCell).first() : cell;
  return inside.length > 0 ? inside : null;
}
