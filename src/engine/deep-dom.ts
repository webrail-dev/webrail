import type { Frame, JSHandle, Page } from "playwright";

/** Like `document.querySelectorAll`, but also looks inside open shadow roots, where many apps build their forms. */
function deepAll(selector: string): HTMLElement[] {
  const found: HTMLElement[] = [];
  const walk = (root: Document | ShadowRoot) => {
    found.push(...Array.from(root.querySelectorAll<HTMLElement>(selector)));
    for (const el of Array.from(root.querySelectorAll("*"))) if (el.shadowRoot) walk(el.shadowRoot);
  };
  walk(document);
  return found;
}

export type DeepAll = typeof deepAll;

/** Runs `fn` in the page with `deepAll` as its first argument. `fn` must not use anything else from outside. */
export function runInPage<R>(target: Page | Frame, fn: (deepAll: DeepAll) => R): Promise<R>;
export function runInPage<R, A>(target: Page | Frame, fn: (deepAll: DeepAll, arg: A) => R, arg: A): Promise<R>;
export function runInPage<R, A>(target: Page | Frame, fn: (deepAll: DeepAll, arg: A) => R, arg?: A): Promise<R> {
  const args = arg === undefined ? "" : `, ${JSON.stringify(arg)}`;
  return target.evaluate(`(${fn.toString()})(${deepAll.toString()}${args})`) as Promise<R>;
}

/** The same, for an answer that holds elements of the page. */
export function findInPage<R, A>(target: Page | Frame, fn: (deepAll: DeepAll, arg: A) => R, arg: A): Promise<JSHandle<R>> {
  return target.evaluateHandle(`(${fn.toString()})(${deepAll.toString()}, ${JSON.stringify(arg)})`) as Promise<JSHandle<R>>;
}
