import { plainText } from "../engine/plain-text.js";
import type { WebRailRunner } from "../engine/runner.js";
import type { BlueprintRegistry } from "../registry/store.js";
import { normalizeDomain } from "../registry/store.js";
import { addWatch, checkDueWatches, describeChange, keepWatching, listWatches, parseEvery, removeWatch, teller, WATCH_KINDS, type Watch, type WatchCheck, type WatchKind } from "../sites/watch.js";
import { webhookKind } from "../server/webhook-message.js";
import { WATCH_HELP } from "./help.js";

interface Tools {
  runner: WebRailRunner;
  registry: Pick<BlueprintRegistry, "get">;
  /** The policy of the project a command was started in. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
}

const FLAGS = new Set(["json", "pretty", "daemon", "no-desktop", "desktop", "offline", "quiet"]);
const OWN = new Set(["every", "on", "below", "webhook", "session", "params"]);

function parse(args: string[]): { words: string[]; flags: Record<string, string>; inputs: Record<string, string | number | boolean> } {
  const words: string[] = [];
  const flags: Record<string, string> = {};
  const inputs: Record<string, string | number | boolean> = {};
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (!arg.startsWith("--")) {
      words.push(arg);
      continue;
    }
    const [name, ...rest] = arg.slice(2).split("=");
    const next = args[i + 1];
    let value = rest.length > 0 ? rest.join("=") : undefined;
    if (value === undefined && FLAGS.has(name!)) value = "true";
    if (value === undefined && name === "session" && (next === undefined || next.startsWith("--"))) value = "default";
    if (value === undefined) {
      if (next === undefined || next.startsWith("--")) throw new Error(`INVALID_PARAM: --${name} needs a value.`);
      value = next;
      i++;
    }
    if (FLAGS.has(name!) || OWN.has(name!)) flags[name!] = value;
    else inputs[name!] = value;
  }
  if (flags.params) {
    let given: unknown;
    try {
      given = JSON.parse(flags.params);
    } catch {
      given = null;
    }
    if (!given || typeof given !== "object" || Array.isArray(given)) throw new Error("INVALID_PARAM: --params must be a JSON object.");
    for (const [name, value] of Object.entries(given)) if (["string", "number", "boolean"].includes(typeof value)) inputs[name] = value as string;
  }
  return { words, flags, inputs };
}

const every = (minutes: number): string => (minutes % 1440 === 0 ? `${minutes / 1440}d` : minutes % 60 === 0 ? `${minutes / 60}h` : `${minutes}m`);
const when = (at: number | undefined): string => (at ? new Date(at).toLocaleString() : "not yet");

/** A webhook address is a secret: whoever has it can write to the channel. */
const shown = (watch: Watch) => ({
  id: watch.id,
  domain: watch.domain,
  action: watch.intent,
  ...(watch.params && Object.keys(watch.params).length > 0 ? { inputs: watch.params } : {}),
  every: every(watch.everyMinutes),
  on: watch.on && watch.on.length > 0 ? watch.on : ["everything"],
  ...(watch.below !== undefined ? { below: watch.below } : {}),
  ...(watch.session ? { session: watch.session } : {}),
  tells: [...(watch.webhook ? [`${webhookKind(watch.webhook)} webhook`] : []), ...((watch.desktop ?? !watch.webhook) ? ["this computer"] : [])],
  entries: watch.seen?.length ?? 0,
  lastCheck: watch.lastCheckAt ? new Date(watch.lastCheckAt).toISOString() : null,
  lastChange: watch.lastChangeAt ? new Date(watch.lastChangeAt).toISOString() : null,
  ...(watch.lastError ? { problem: watch.lastError } : {}),
});

function printCheck(check: WatchCheck): void {
  const name = plainText(`${check.domain}/${check.intent}`);
  if (!check.ok) console.log(`${name}: no answer (${plainText(check.error ?? "unknown")})`);
  else if (check.first) console.log(`${name}: ${check.items} entries remembered. Differences show from the next check on.`);
  else if (check.changes.length === 0) console.log(`${name}: nothing changed (${check.items} entries)`);
  else {
    console.log(`${name}: ${check.changes.length} ${check.changes.length === 1 ? "change" : "changes"}`);
    for (const change of check.changes.slice(0, 50)) console.log(`  ${plainText(describeChange(change))}${change.url ? `  ${plainText(change.url)}` : ""}`);
  }
}

/** `webrail watch …`. Throws with a sentence for the person when something is wrong with what they typed. */
export async function runWatchCommand(args: string[], tools: () => Promise<Tools>): Promise<void> {
  const { words, flags, inputs } = parse(args);
  const wantJson = flags.json === "true" || flags.pretty === "true";
  const say = (json: object, text: string) => console.log(wantJson ? JSON.stringify(json, null, 2) : text);
  const sub = words[0] ?? "list";

  if (sub === "list") {
    const watches = listWatches();
    if (wantJson) return void console.log(JSON.stringify({ watches: watches.map(shown) }, null, 2));
    if (watches.length === 0) return void console.log(`Nothing is watched yet.\n\n${WATCH_HELP}`);
    for (const watch of watches) {
      const w = shown(watch);
      const asked = Object.entries(watch.params ?? {}).map(([k, v]) => ` --${k} "${v}"`).join("");
      console.log(`${w.id}  ${plainText(`${w.domain} ${w.action}${asked}`)}\n          every ${w.every}, on ${w.on.join(", ")}${w.below !== undefined ? ` at or below ${w.below}` : ""}, tells ${w.tells.join(" and ") || "nobody: ask with `webrail watch check`"}`);
      console.log(`          last check ${when(watch.lastCheckAt)}, last change ${when(watch.lastChangeAt)}${watch.lastError ? `\n          Problem: ${plainText(watch.lastError)}` : ""}`);
    }
    return;
  }

  if (sub === "remove") {
    if (words.length !== 2) throw new Error("INVALID_PARAM: Say which one: webrail watch remove <id>. `webrail watch` shows the ids.");
    const ok = removeWatch(words[1]!);
    if (!ok) process.exitCode = 1;
    return say({ ok, id: words[1] }, ok ? `Removed ${words[1]}.` : `There is no watch "${plainText(words[1]!)}". \`webrail watch\` shows all.`);
  }

  if (sub === "background") {
    const { autostartState, disableAutostart, enableAutostart } = await import("../config/autostart.js");
    const wish = words[1] ?? "status";
    if (!["on", "off", "status"].includes(wish)) throw new Error("INVALID_PARAM: Use webrail watch background on, off or status.");
    const state = wish === "on" ? await enableAutostart() : wish === "off" ? await disableAutostart() : autostartState();
    if (!state.supported && wish === "on") process.exitCode = 1;
    return say(
      { ok: state.supported || wish !== "on", ...state },
      !state.supported ? "This system has no supported autostart. Run `webrail watch check --daemon` instead."
      : state.enabled ? `On: your watches are checked, and saved sign-ins kept, whenever you are logged in to this computer (${state.file}).`
      : "Off: your watches are checked only while an agent with webrail or `webrail watch check --daemon` is running.",
    );
  }

  if (sub === "check") {
    const { runner, policyCheck } = await tools();
    const withPolicy = policyCheck ? { run: ((d, i, p, o) => runner.run(d, i, p, { ...o, policyCheck })) as WebRailRunner["run"] } : runner;
    const onCheck = (check: WatchCheck) => (wantJson ? console.log(JSON.stringify(check)) : check.first || !check.ok || check.changes.length > 0 ? printCheck(check) : undefined);
    if (flags.daemon === "true") {
      // Nobody asked for this visit just now, so no tab is opened while they work.
      process.env.WEBRAIL_NO_OWN_CHROME = "1";
      if (listWatches().length === 0) throw new Error("INVALID_PARAM: Nothing is watched yet. Add one first: webrail watch <site> <action>.");
      const { stop } = keepWatching({ runner: async () => withPolicy, onCheck, unref: false });
      console.error("Checking everything that is due. Press Ctrl+C to stop.");
      await new Promise<void>((resolve) => {
        process.once("SIGINT", resolve);
        process.once("SIGTERM", resolve);
      });
      return stop();
    }
    const ids = words.slice(1);
    const missing = ids.filter((id) => !listWatches().some((w) => w.id === id));
    if (missing.length > 0) throw new Error(`INVALID_PARAM: There is no watch "${plainText(missing[0]!)}". \`webrail watch\` shows all.`);
    // The person looks at the answer right here, so only a webhook is told as well.
    const tell = teller();
    const checks = await checkDueWatches(withPolicy, async (watch, ...rest) => (watch.webhook ? tell({ ...watch, desktop: false }, ...rest) : false), ids.length > 0 ? { ids } : { everything: true });
    if (wantJson) console.log(JSON.stringify({ checks }, null, 2));
    else if (checks.length === 0) console.log("Nothing is watched yet. Add one: webrail watch <site> <action>.");
    else checks.forEach(printCheck);
    if (checks.some((check) => !check.ok)) process.exitCode = 1;
    return;
  }

  const [site, action] = sub === "add" ? words.slice(1) : words;
  if (!site || !action || words.length > (sub === "add" ? 3 : 2)) throw new Error("INVALID_PARAM: Say which site and which action: webrail watch <site> <action>. `webrail discover <site>` shows its actions.");
  const on = (flags.on ?? "").split(",").map((kind) => kind.trim()).filter(Boolean) as WatchKind[];
  const unknown = on.find((kind) => !WATCH_KINDS.includes(kind));
  if (unknown) throw new Error(`INVALID_PARAM: --on knows ${WATCH_KINDS.join(", ")}, not "${plainText(unknown)}".`);
  const below = flags.below === undefined ? undefined : Number(flags.below);
  if (below !== undefined && !(Number.isFinite(below) && below >= 0)) throw new Error("INVALID_PARAM: --below needs a number, for example --below 50.");
  if (flags.webhook && !(URL.canParse(flags.webhook) && new URL(flags.webhook).protocol === "https:")) throw new Error("INVALID_PARAM: --webhook needs an https address.");
  const { runner, registry, policyCheck } = await tools();
  const domain = normalizeDomain(site);
  if (registry.get(domain, action)?.actionKind === "write") throw new Error(`INVALID_PARAM: ${plainText(action)} changes something on the site. Only actions that read can be watched.`);
  const watch = addWatch({
    domain,
    intent: action,
    params: inputs,
    ...(flags.every ? { everyMinutes: parseEvery(flags.every) } : {}),
    on,
    ...(below !== undefined ? { below } : {}),
    ...(flags.session ? { session: flags.session } : {}),
    ...(flags.webhook ? { webhook: flags.webhook } : {}),
    ...(flags["no-desktop"] ? { desktop: false } : flags.desktop ? { desktop: true } : {}),
  });
  const run = ((d, i, p, o) => runner.run(d, i, p, { ...o, ...(policyCheck ? { policyCheck } : {}) })) as WebRailRunner["run"];
  const [check] = await checkDueWatches({ run }, null, { ids: [watch.id] });
  if (!check?.ok) {
    // A watch that never worked would only be silent.
    if (!watch.seen) removeWatch(watch.id);
    throw new Error(`WATCH_FAILED: ${domain}/${action} gave no answer, so it is not watched: ${plainText(check?.error ?? "unknown")}`);
  }
  const { autostartState } = await import("../config/autostart.js");
  const isAlwaysOn = autostartState().enabled;
  say(
    { ok: true, watch: shown({ ...watch, seen: listWatches().find((w) => w.id === watch.id)?.seen }), background: isAlwaysOn },
    [
      `Watching ${plainText(`${domain}/${action}`)}: ${check.items} entries remembered, checked every ${every(watch.everyMinutes)} (id ${watch.id}).`,
      isAlwaysOn ? "It runs whenever you are logged in to this computer." : "It is checked while an agent with webrail is running. To check always: webrail watch background on",
    ].join("\n"),
  );
}
