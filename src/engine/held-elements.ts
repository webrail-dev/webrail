import { selectors, type Frame, type Locator, type Page } from "playwright";

/**
 * The page keeps the controls that an agent was shown in a list of its own, by their numbers. A mark on the element
 * itself would be lost where an editor puts its own markup back, and a copy of the element would carry it as well.
 */
export interface HeldElements {
  byRef: Map<string, WeakRef<Element>>;
  /** No number is given twice, so that an old one never means something else. */
  next: number;
}
/** Under this symbol the list stands in the page. Functions that run in the page have to spell it out themselves. */
export const HELD_ELEMENTS = "held-elements";
/** A page that draws everything anew at each look uses up many numbers. */
export const SAFE_REF_RE = /^e\d{1,9}$/;

const engine = `({
  queryAll(root, ref) {
    const el = globalThis[Symbol.for(${JSON.stringify(HELD_ELEMENTS)})]?.byRef.get(ref)?.deref();
    return el?.isConnected ? [el] : [];
  },
  query(root, ref) { return this.queryAll(root, ref)[0] ?? null; },
})`;
const names: string[] = [];

/**
 * A browser learns the engine when it is started. One that was running before has to be told right after connecting,
 * before anything is done with a page in it: from then on that page knows only what it knew at that moment.
 */
export function knowHeldElements(): Promise<void> {
  const name = `held${names.length + 1}`;
  names.push(name);
  return selectors.register(name, engine);
}
void knowHeldElements().catch(() => {});

const lastKnown = new WeakMap<Page | Frame, string>();

/** The control with this number, also when the page has taken every mark away. It is never another control. */
export async function heldAt(where: Page | Frame, ref: string): Promise<Locator> {
  if (!SAFE_REF_RE.test(ref)) throw new Error(`Invalid element ref "${ref}"`);
  const last = lastKnown.get(where);
  for (const name of [...(last ? [last] : []), ...[...names].reverse()]) {
    const at = where.locator(`${name}=${ref}`);
    // A page that does not know this engine fails here and not at the press.
    if (await at.count().then(() => true, () => false)) {
      lastKnown.set(where, name);
      return at;
    }
  }
  return where.locator(`[data-wr-ref="${ref}"]`).first();
}
