import { loadPage } from "./bounded-dom.js";
import {
  classifyHttpResponseFailure,
  detectNegativeWriteAck,
  extractFromHtml,
  extractFromJson,
  extractFromJsonLd,
  extractFromNextData,
  isHtmlLikeDocument,
} from "./extractor.js";
import { findNextRequest } from "./paging.js";

/** Text or attribute of the first element that matches, or undefined when there is none. */
function readFirst(html: string, selector: string, attr?: string): string | undefined {
  const el = loadPage(html)(selector).first();
  if (el.length === 0) return undefined;
  return (attr ? el.attr(attr) : el.text())?.trim();
}

/**
 * The parts of a run that read a page. Its author decides how much work that is, so a server that
 * serves many people does them in a process it can end. They take and return plain data only.
 */
export const PAGE_STEPS = {
  classifyHttpResponseFailure,
  detectNegativeWriteAck,
  extractFromHtml,
  extractFromJson,
  extractFromJsonLd,
  extractFromNextData,
  findNextRequest,
  readFirst,
};
export type PageSteps = typeof PAGE_STEPS;
export type PageStepName = keyof PageSteps;
export type PageStepRunner = <K extends PageStepName>(
  step: K,
  ...args: Parameters<PageSteps[K]>
) => Promise<ReturnType<PageSteps[K]>>;

export function callPageStep(step: PageStepName, args: readonly unknown[]): unknown {
  return (PAGE_STEPS[step] as (...all: readonly unknown[]) => unknown)(...args);
}

export const runPageStepHere = (async (step: PageStepName, ...args: unknown[]) =>
  callPageStep(step, args)) as PageStepRunner;

/** Below this length no page without scripts is slow, and handing it to another process would cost more than reading it. */
const SMALL_PAGE_CHARS = 16_000;
/** JSON is quick to read, but a large answer takes many times its size in memory. */
const SMALL_JSON_CHARS = 500_000;

export function isHeavyPageStep(step: PageStepName, args: readonly unknown[]): boolean {
  // What stands in a script is read in a form of its own, in which a few letters can stand for a lot of data.
  if (step === "extractFromNextData" || ((step === "extractFromHtml" || step === "extractFromJsonLd") && /<script/i.test(args[0] as string))) return true;
  if (step === "classifyHttpResponseFailure") {
    const { body, contentType } = args[0] as Parameters<typeof classifyHttpResponseFailure>[0];
    return body.length > SMALL_PAGE_CHARS && isHtmlLikeDocument(body, contentType);
  }
  if (step === "findNextRequest") {
    const [{ nextPage }, , { body }] = args as Parameters<typeof findNextRequest>;
    return nextPage?.from === "html_link" && body.length > SMALL_PAGE_CHARS;
  }
  if (step === "detectNegativeWriteAck") return ((args[1] as string | undefined)?.length ?? 0) > SMALL_JSON_CHARS;
  return (args[0] as string).length > (step === "extractFromJson" ? SMALL_JSON_CHARS : SMALL_PAGE_CHARS);
}
