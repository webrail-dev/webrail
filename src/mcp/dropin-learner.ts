import type { BrowserContext, Locator, Page, Request } from "playwright";
import { WEBRAIL } from "../config/own-command.js";
import { renameQuestion } from "../compiler/judging.js";
import { describeControl, boxOf, isInBox, noteChoice, noteTyped, numbersBeside } from "../engine/named-control.js";
import { createSessionRecorder, NOISE_PATH_REGEX, type RecordedActionStep } from "../compiler/recorder.js";
import {
  ActSessionManager,
  auditPageAuth,
  deriveSafeAutoCompileIntentFromUrl,
  extractStableElementSelector,
  focusedElementSelector,
  hasCookieAuthOrSecret,
  readPageLook,
  type PageAuthAudit,
  type PageLook,
} from "../engine/act-session.js";
import { assertSafePublicUrl } from "../engine/net-guard.js";
import { getRegistrableDomain } from "../engine/public-suffix.js";
import type { RunResult } from "../engine/runner.js";
import { isEffectiveWriteBlueprint, isStrictReadOnlyLookupPost } from "../engine/safety-policy.js";
import { normalizeDomain, type BlueprintRegistry } from "../registry/store.js";
import {
  detectPlaintextSecretOrCard,
  isSensitiveParamKey,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  type Blueprint,
} from "../schema/blueprint.js";
import { savedActionsFor, summarizeAction, type SavedActionOffer, type SavedActionSummary } from "./saved-actions.js";

const DEFAULT_IDLE_MS = 5 * 60_000;
/** Longest time browser_close waits for actions that are still being checked. */
const MAX_FINISH_MS = 12_000;
/** Signing in and paying are never turned into actions. */
const NEVER_LEARN_PATH_RE =
  /\/(?:log[-_]?in|sign[-_]?in|sign[-_]?up|log[-_]?out|sign[-_]?out|register|oauth|sso|password|reset[-_]?password|check[-_]?out|pay|payments?|purchase)(?:\/|$)/i;

export type LearnedAction = SavedActionSummary & {
  /** Set when the site needs a sign-in that is not saved on this machine yet. */
  needsLogin?: string;
};

export interface DropInLearnerOptions {
  registry: () => BlueprintRegistry;
  /** Runs an action once without saving it, with the saved login of the site if there is one. */
  tryRun: (bp: Blueprint, params: Record<string, string | number | boolean>) => Promise<RunResult>;
  policyCheck: () => ((url: string, actionKind: "read" | "write") => void) | undefined;
  hasSavedLogin: (domain: string) => boolean;
  allowLocalhost: boolean;
  /** Told about every public action that was saved and tried, so that it can be shared with everybody. */
  onPublicSaved?: (bp: Blueprint) => void;
  /** Time without activity after which a task counts as finished. */
  idleMs?: number;
}

export type LearnedStep =
  | { action: "click" }
  | { action: "fill" | "select"; value: string }
  | { action: "press"; key: string };

/** What happened on one site between arriving there and leaving it. */
interface Task {
  site: string;
  url: string;
  recorder: ReturnType<typeof createSessionRecorder>;
  audit: PageAuthAudit;
  look: PageLook | null;
  signedIn: boolean;
  /** True once the agent used the page, not only opened it. */
  acted: boolean;
  typed: string[];
  /** Requests that changed something and were caused by an action of the agent. */
  writes: string[];
}

export interface PageLearning {
  /** Performs an action of the agent. Its steps are recorded unless the action was refused. */
  during<T extends { refusal: unknown }>(target: Locator | null, steps: LearnedStep[], run: () => Promise<T>): Promise<T>;
  /** Remembers what the page shows now. Call it whenever the agent gets to see the page. */
  look(): Promise<void>;
  /** Ends the task and waits until its action is saved. */
  finish(): Promise<void>;
  dispose(): void;
}

function siteOf(url: string): string | null {
  if (!/^https?:/i.test(url) || !URL.canParse(url)) return null;
  const { hostname } = new URL(url);
  return getRegistrableDomain(hostname) ?? hostname;
}

function isWriteRequest(req: Request, task: Task): boolean {
  const method = req.method();
  const url = req.url();
  if (["GET", "HEAD", "OPTIONS"].includes(method) || siteOf(url) !== task.site) return false;
  if (!["document", "xhr", "fetch"].includes(req.resourceType())) return false;
  const { pathname } = new URL(url);
  const body = req.postData() ?? "";
  // Signing in is how a task starts, not what it is for.
  const isSignIn = NEVER_LEARN_PATH_RE.test(pathname) || task.recorder.holdsSecret(body, true);
  return (
    !isSignIn && !NOISE_PATH_REGEX.test(pathname) && !isStrictReadOnlyLookupPost({ method, url, bodyTemplate: body })
  );
}

function writeIntent(url: string): string {
  const words = new URL(url).pathname
    .toLowerCase()
    .split("/")
    .map((part) => part.replace(/\.[a-z]+$/, "").replace(/[^a-z]+/g, "_").replace(/^_+|_+$/g, ""))
    .filter((part) => part.length > 1 && part !== "api");
  return `submit_${words.slice(-2).join("_") || "form"}`.slice(0, 48);
}

/** Two recordings of the same request, whatever values they were made with. */
function requestKey(bp: Blueprint): string {
  const t1 = bp.tier1_http;
  const { steps, shows } = bp.tier2_dom ?? {};
  if (shows) return JSON.stringify([steps?.map((s) => ("control" in s && s.control?.name) || ("selector" in s && s.selector) || ("urlTemplate" in s && s.urlTemplate)), Object.keys(bp.inputs).sort()]);
  return JSON.stringify([t1?.method, t1?.urlTemplate, Object.keys(t1?.queryParams ?? {}).sort(), t1?.bodyTemplate]);
}

/** An action with typed text baked in repeats that one search, and may hold personal data. */
function keepsTypedText(bp: Blueprint, typed: string[]): boolean {
  const t1 = bp.tier1_http!;
  const url = new URL(t1.urlTemplate);
  const values = [
    ...url.pathname.split("/").map((part) => decodeURIComponent(part)),
    ...url.searchParams.values(),
    ...Object.values(t1.queryParams ?? {}),
  ].map((v) => v.trim().toLowerCase());
  const body = (t1.bodyTemplate ?? "").toLowerCase();
  const form = new URLSearchParams(body).toString();
  return typed.some((text) => {
    const inForm = new URLSearchParams([["", text]]).toString().slice(1);
    return values.includes(text) || body.includes(text) || form.includes(inForm);
  });
}

/**
 * Learns from what the agent does in the browser. A task ends when the browser closes, the agent
 * leaves for another site, or nothing happens for a while. Its request is then saved as an action
 * on this machine, so the next run needs no browser.
 */
export class DropInLearner {
  private saved: LearnedAction[] = [];
  private readonly broken = new Set<string>();

  constructor(private readonly opts: DropInLearnerOptions) {}

  /** Remembers how a saved action did, so that one the site has outgrown is learned again. */
  noteRun(bp: Blueprint, res: RunResult): void {
    if (res.ok) this.broken.delete(bp.id);
    else if (res.errorCode === "EXECUTION_FAILED") this.broken.add(bp.id);
  }

  /** Actions worth offering for the page at `url`. */
  offer(url: string): SavedActionOffer | null {
    return savedActionsFor(
      this.opts.registry(),
      url,
      (bp) =>
        !this.broken.has(bp.id) &&
        // Without a saved login these only work if the site turned out not to need one.
        (!bp.sessionRequired || Boolean(bp.telemetry.lastVerifiedAt) || this.opts.hasSavedLogin(bp.domain)),
    );
  }

  /** Actions saved since the last call. */
  takeSaved(): LearnedAction[] {
    const saved = this.saved;
    this.saved = [];
    return saved;
  }

  watch(page: Page, context: BrowserContext | null, isSignedIn: () => boolean): PageLearning {
    const learning = new Set<Promise<void>>();
    let task: Task | null = null;
    let acting = false;
    let idle: NodeJS.Timeout | undefined;

    const begin = (url: string, site: string) => {
      const recorder = createSessionRecorder(page, { intent: "__pending_task__" });
      recorder.noteActionStep({ action: "goto", url });
      task = {
        site,
        url,
        recorder,
        audit: auditPageAuth(page, url),
        look: null,
        signedIn: isSignedIn(),
        acted: false,
        typed: [],
        writes: [],
      };
    };
    const end = () => {
      clearTimeout(idle);
      const done = task;
      task = null;
      if (!done) return;
      done.audit.dispose();
      done.recorder.detach();
      if (!done.look) return;
      // Asked for now, because the context may be closed by the time the answer is needed.
      const cookies = context ? context.cookies([...done.audit.visitedUrls]).catch(() => null) : Promise.resolve([]);
      const job = this.learn(done, cookies).catch(() => {});
      learning.add(job);
      void job.then(() => learning.delete(job));
    };
    const onRequest = (req: Request) => {
      try {
        if (acting && task && isWriteRequest(req, task)) task.writes.push(req.url());
        if (!req.isNavigationRequest() || req.frame() !== page.mainFrame()) return;
        const site = siteOf(req.url());
        if (!site) return;
        if (task?.site !== site) {
          end();
          begin(req.url(), site);
        } else if (!acting && !req.redirectedFrom()) {
          task.recorder.noteActionStep({ action: "goto", url: req.url() });
        }
      } catch {
        // A request without a frame, for example from a service worker.
      }
    };
    page.on("request", onRequest);

    const look = async () => {
      const seen = await readPageLook(page);
      const site = seen && siteOf(seen.url);
      if (!site) return;
      if (task?.site !== site) {
        end();
        begin(seen.url, site);
      }
      const current = task as Task | null;
      if (!current) return;
      current.look = seen;
      current.signedIn ||= isSignedIn();
      await current.recorder.captureVisibleTextSamples({ replace: true }).catch(() => []);
      clearTimeout(idle);
      idle = setTimeout(end, this.opts.idleMs ?? DEFAULT_IDLE_MS);
      idle.unref();
    };

    return {
      look,
      during: async (target, steps, run) => {
        const at = target
          ? await extractStableElementSelector(target)
          : { selector: await focusedElementSelector(page), label: undefined, isSensitive: false, names: [] };
        // After a pause the last task has ended, and this action starts a new one.
        if (!task) await look();
        const current = task as Task | null;
        current?.recorder.beforeStep();
        await current?.recorder.notePasswordFields();
        at.isSensitive ||= current?.recorder.isPasswordField(at.names) ?? false;
        for (const step of steps) {
          if (step.action !== "fill") continue;
          const text = step.value.trim().toLowerCase();
          current?.typed.push(text);
          if (!at.isSensitive) current?.recorder.noteTypedInput(step.value);
          else current?.recorder.noteSecret(step.value);
        }
        const isPress = steps.some((s) => s.action === "click" || (s.action === "press" && /^(?:Enter|Space| )$/.test(s.key)));
        const numbers = target && isPress ? await numbersBeside(target) : [];
        if (target && steps.some((s) => s.action === "fill" || s.action === "select")) await noteTyped(target);
        const { control, sent, path, choice } = target ? await describeControl(target, current?.recorder.filledIn()) : {};
        const cover = target && isPress && !current?.recorder.hasPressed() ? await boxOf(target) : null;
        const maybe = !cover && target && isPress && !current?.recorder.hasPressed() ? await isInBox(target) : false;
        if (cover) current?.recorder.beforeCover();
        if (isPress && !cover) await current?.recorder.beforePress(numbers);
        if (target && isPress) await noteChoice(target);
        acting = true;
        try {
          const res = await run();
          if (current && !res.refusal && cover) current.recorder.noteCover(cover);
          else if (current && !res.refusal) {
            current.acted = true;
            const selector = at.isSensitive ? null : (at.selector ?? path);
            if (!selector && steps.length > 0) current.recorder.noteMissingStep(at.isSensitive ? "something secret was typed" : "a control cannot be told from the others");
            for (const step of selector ? steps : []) {
              current.recorder.noteActionStep({ ...step, selector, label: at.label, control: step.action === "click" || step.action === "press" ? sent : control, ...(step.action === "fill" || step.action === "select" ? { sent } : {}), ...(step.action === "click" && maybe ? { maybe } : step.action === "click" && choice ? { choice } : {}) } as RecordedActionStep);
            }
            if (isPress && !maybe) current.recorder.noteOwnPress();
            if (isPress) await current.recorder.afterPress();
          }
          return res;
        } finally {
          acting = false;
        }
      },
      finish: async () => {
        await look();
        end();
        let timer: NodeJS.Timeout | undefined;
        await Promise.race([
          Promise.all(learning),
          new Promise((resolve) => (timer = setTimeout(resolve, MAX_FINISH_MS))),
        ]);
        clearTimeout(timer);
      },
      dispose: () => {
        end();
        page.off("request", onRequest);
      },
    };
  }

  private async learn(task: Task, pendingCookies: Promise<Array<{ name: string; value: string; httpOnly: boolean }> | null>) {
    const { recorder, audit, look } = task;
    await recorder.flush(2000);
    const cookies = await pendingCookies;
    if (!(await audit.flush(2000)) || audit.state.hadAuditError || !cookies || !look || look.hasSecretField) return;

    // Any cookie that could be a login counts as one. A site that turns out to be open still works.
    const signedIn =
      task.signedIn ||
      audit.state.hadAuthSignal ||
      cookies.some((c) => c.httpOnly || hasCookieAuthOrSecret(`${c.name}=${c.value}`));
    if (signedIn || task.writes.length > 0) return this.learnPrivate(task, look, signedIn);

    const registry = this.opts.registry();
    await ActSessionManager.savePublicSession(
      {
        recorder,
        audit,
        initialUrl: task.url,
        policyCheck: this.opts.policyCheck(),
        hadSecurityOrPaymentBlock: false,
        cookies: async () => cookies,
        look: async () => look,
      },
      {
        registry: {
          get: registry.get.bind(registry),
          save: registry.save.bind(registry),
          saveIfAbsent: (bp) => {
            const saved = this.save(bp, task);
            if (saved?.visibility === "public") this.opts.onPublicSaved?.(saved);
            return saved;
          },
        },
        allowLocalhostAutoCompile: this.opts.allowLocalhost,
      },
    );
  }

  /** Pages behind a login, and actions that change data. Both stay on this machine. */
  private async learnPrivate(task: Task, look: PageLook, signedIn: boolean): Promise<void> {
    const lastWrite = task.writes.at(-1);
    const actionKind = lastWrite ? "write" : "read";
    // Never replays a write or a request that carried a login; it checks those against what was seen.
    const compiled = await task.recorder.compileAndVerify({
      intent: lastWrite ? writeIntent(lastWrite) : "read_items",
      actionKind,
      visibility: "private",
      allowLlmAssist: false,
    });
    const t1 = compiled.blueprint?.tier1_http;
    if (lastWrite && compiled.ok && compiled.blueprint?.tier2_dom?.shows) {
      const saved = this.saveSteps(compiled.blueprint, lastWrite, task, signedIn);
      // Asked about the name it was saved under.
      const last = this.saved.at(-1);
      if (saved && last && compiled.question && renameQuestion(compiled.question.id, saved.id)) Object.assign(last, { question: compiled.question });
      return;
    }
    if (!compiled.ok || !compiled.blueprint || !t1) return;
    const intent = lastWrite
      ? compiled.blueprint.intent
      : deriveSafeAutoCompileIntentFromUrl(t1.urlTemplate, look.url, Object.keys(t1.queryParams ?? {}));
    const bp = sanitizeBlueprint({
      ...compiled.blueprint,
      id: `${compiled.blueprint.domain}/${intent}`,
      intent,
      visibility: "private",
      ...(signedIn ? { sessionRequired: true } : {}),
      // The saved login of the site is used instead of a separate secret.
      tier1_http: { ...t1, vaultBindings: undefined },
    });
    const url = t1.urlTemplate.replace(/\{\{[^}]+\}\}/g, "x");
    if (
      isEffectiveWriteBlueprint(bp) !== Boolean(lastWrite) ||
      NEVER_LEARN_PATH_RE.test(new URL(url).pathname) ||
      Object.keys(bp.inputs).some(isSensitiveParamKey) ||
      scrubBlueprintCredentials(bp).scrubbedCount > 0 ||
      detectPlaintextSecretOrCard(bp) !== null
    ) {
      return;
    }
    this.opts.policyCheck()?.(url, "read");
    await assertSafePublicUrl(url, { allowLocalhost: this.opts.allowLocalhost });

    if (!lastWrite) {
      const sample = Object.fromEntries(
        Object.entries(bp.inputs).flatMap(([name, def]) => (def.default === undefined ? [] : [[name, def.default]])),
      );
      const res = await this.opts.tryRun(bp, sample);
      const cannotCheck = res.errorCode === "AUTH_REQUIRED" && !this.opts.hasSavedLogin(bp.domain);
      if (!res.ok && !cannotCheck) return;
      if (res.ok) bp.telemetry.lastVerifiedAt = new Date().toISOString();
    }
    this.save(bp, task);
  }

  /** A change that was done on the page is saved the way it was done, unless something in it is private. */
  private saveSteps(learned: Blueprint, changed: string, task: Task, signedIn: boolean): Blueprint | null {
    const bp = sanitizeBlueprint({ ...learned, ...(signedIn ? { sessionRequired: true } : {}) });
    const text = JSON.stringify(bp).toLowerCase();
    if (
      NEVER_LEARN_PATH_RE.test(new URL(changed).pathname) ||
      Object.keys(bp.inputs).some(isSensitiveParamKey) ||
      scrubBlueprintCredentials(bp).scrubbedCount > 0 ||
      detectPlaintextSecretOrCard(bp) !== null ||
      task.typed.some((typed) => typed.length > 2 && text.includes(typed))
    ) {
      return null;
    }
    return this.store(bp, true);
  }

  private save(learned: Blueprint, task: Task): Blueprint | null {
    const t1 = learned.tier1_http;
    if (!t1) return null;
    const readsWholePage = t1.responseType === "html" && t1.itemSelector === "html";
    const isPageItself = t1.responseType !== "json" && !task.acted && Object.keys(learned.inputs).length === 0;
    // Opening the page again already does this over HTTP.
    if (readsWholePage || isPageItself) return null;

    const typed = task.typed.filter((text) => text.length > 2);
    if (keepsTypedText(learned, typed)) return null;
    const steps = JSON.stringify(learned.tier2_dom ?? {}).toLowerCase();
    const path = new URL(t1.urlTemplate).pathname.replace(/%7B%7B(\w+)%7D%7D/gi, "<$1>").slice(0, 60);
    const fields = Object.keys(t1.fields).filter((name) => /^\w{1,24}$/.test(name)).slice(0, 5);
    const isWrite = isEffectiveWriteBlueprint(learned);
    const bp: Blueprint = {
      ...learned,
      description: isWrite ? `Sends data to ${path}` : `Reads ${path} (${fields.join(", ")})`,
      // A recorded value must not be sent again just because the caller left it out.
      inputs: Object.fromEntries(
        Object.entries(learned.inputs).map(([name, def]) => [
          name,
          def.required ? { ...def, default: undefined, example: undefined } : def,
        ]),
      ),
      tier2_dom: typed.some((text) => steps.includes(text)) ? undefined : learned.tier2_dom,
    };
    return this.store(bp, isWrite);
  }

  private store(bp: Blueprint, isWrite: boolean): Blueprint | null {
    const registry = this.opts.registry();
    const domain = normalizeDomain(bp.domain);
    const known = registry.list({ domain }).filter((other) => normalizeDomain(other.domain) === domain);
    const canReplace = (other: Blueprint) => other.source !== "seed" && this.broken.has(other.id);
    if (known.some((other) => requestKey(other) === requestKey(bp) && !canReplace(other))) return null;
    for (const intent of [bp.intent, `${bp.intent}_2`, `${bp.intent}_3`]) {
      const named = { ...bp, intent, id: `${domain}/${intent}` };
      const old = registry.get(domain, intent);
      const saved =
        old && canReplace(old)
          ? registry.save({
              ...named,
              version: old.version + 1,
              visibility: old.visibility === "private" ? "private" : named.visibility,
            })
          : registry.saveIfAbsent(named);
      if (!saved) continue;
      this.broken.delete(saved.id);
      const unverified = saved.sessionRequired && !isWrite && !saved.telemetry.lastVerifiedAt;
      this.saved.push({
        ...summarizeAction(saved),
        ...(unverified ? { needsLogin: `${WEBRAIL} login https://${domain}` } : {}),
      });
      return saved;
    }
    return null;
  }
}
