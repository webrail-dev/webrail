/**
 * What runs inside the box: a process of its own that was given no rights (no files, no programs, no
 * network, no environment). The saved code stands in a fresh context in which nothing but JavaScript
 * itself exists. It holds no real browser object, only descriptions; every wish goes out as one line of
 * text and is carried out, or refused, by `outside.ts`.
 */

/** Runs in the fresh context. Everything the code can touch is made here, so nothing leads back to Node. */
const LIBRARY = String.raw`(function (send, later, urls) {
  "use strict";
  const waiting = new Map(); const callbacks = new Map(); const sync = new Map(); let n = 0;
  const IN_PAGE = new Set(["evaluate", "evaluateAll", "evaluateHandle", "$eval", "$$eval", "waitForFunction"]);
  const CHAIN = new Set(["locator", "getByRole", "getByText", "getByLabel", "getByPlaceholder", "getByAltText", "getByTitle", "getByTestId", "filter", "first", "last", "nth", "and", "or", "frameLocator", "contentFrame", "owner", "describe"]);
  const own = new WeakMap(); // what stands behind an object that the code holds
  const out = (v, inPage, depth) => {
    depth = depth || 0; if (depth > 40) throw new Error("the value is too deep");
    if (v === undefined) return { $: "u" };
    if (v === null || typeof v === "string" || typeof v === "boolean") return v;
    if (typeof v === "number") return Number.isFinite(v) ? v : { $: "n", s: String(v) };
    if (typeof v === "bigint") return { $: "i", s: String(v) };
    if (typeof v === "function") { if (own.has(v)) return own.get(v); if (inPage) return { $: "f", s: Function.prototype.toString.call(v) }; const id = ++n; callbacks.set(id, v); return { $: "c", id }; }
    if (own.has(v)) return own.get(v);
    if (v instanceof RegExp) return { $: "r", s: v.source, f: v.flags };
    if (v instanceof Date) return { $: "d", s: v.getTime() };
    if (v instanceof Error) return { $: "e", s: String(v.message) };
    if (v instanceof Uint8Array || v instanceof ArrayBuffer) return { $: "b", s: base64(v instanceof ArrayBuffer ? new Uint8Array(v) : v) };
    if (Array.isArray(v)) return v.map((x) => out(x, inPage, depth + 1));
    if (v instanceof Map) return out(Object.fromEntries(v), inPage, depth + 1);
    if (v instanceof Set) return out(Array.from(v), inPage, depth + 1);
    if (typeof v.toJSON === "function") return out(v.toJSON(), inPage, depth + 1);
    const o = {}; for (const k of Object.keys(v)) o[k === "$" ? "$$" : k] = out(v[k], inPage, depth + 1); return o;
  };
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const base64 = (b) => { let s = ""; for (let i = 0; i < b.length; i += 3) { const x = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0); s += A[x >> 18] + A[(x >> 12) & 63] + (i + 1 < b.length ? A[(x >> 6) & 63] : "=") + (i + 2 < b.length ? A[x & 63] : "="); } return s; };
  const bytes = (s) => { s = String(s).replace(/[^A-Za-z0-9+/]/g, ""); const b = new Uint8Array(Math.floor((s.length * 3) / 4)); let p = 0; for (let i = 0; i < s.length; i += 4) { const x = (A.indexOf(s[i]) << 18) | (A.indexOf(s[i + 1]) << 12) | (Math.max(0, A.indexOf(s[i + 2])) << 6) | Math.max(0, A.indexOf(s[i + 3])); if (p < b.length) b[p++] = x >> 16; if (p < b.length) b[p++] = (x >> 8) & 255; if (p < b.length) b[p++] = x & 255; } return b; };
  const into = (v) => {
    if (v === null || typeof v !== "object") return v;
    if (Array.isArray(v)) return v.map(into);
    switch (v.$) {
      case undefined: { const o = {}; for (const k of Object.keys(v)) o[k === "$$" ? "$" : k] = into(v[k]); return o; }
      case "u": return undefined; case "n": return Number(v.s); case "i": return BigInt(v.s); case "d": return new Date(v.s);
      case "r": return new RegExp(v.s, v.f); case "b": return bytes(v.s); case "e": return new Error(v.s);
      case "o": return held(v); case "l": return locator(v.base, v.chain);
    }
    return undefined;
  };
  const ask = (target, method, args) => new Promise((ok, no) => {
    const i = ++n; const from = new Error("x").stack; waiting.set(i, { ok, no, from });
    const inPage = IN_PAGE.has(method);
    try { send(JSON.stringify({ i, t: target, m: method, a: args.map((x) => out(x, inPage)) })); } catch (e) { waiting.delete(i); no(e); }
  });
  const locators = new Map();
  const locator = (base, chain) => {
    const what = { $: "l", base, chain };
    const p = new Proxy(function () {}, { get(_, k) {
      if (typeof k !== "string" || k === "then" || k === "toJSON") return undefined;
      if (CHAIN.has(k)) return (...a) => locator(base, chain.concat([[k, a.map((x) => out(x, false))]]));
      if (k === "page") return () => held({ $: "o", id: base, k: "Page" });
      if (k === "all") return async () => { const c = await ask(what, "count", []); return Array.from({ length: c }, (_, i) => locator(base, chain.concat([["nth", [i]]]))); };
      if (k === "toString") return () => "locator";
      return (...a) => ask(what, k, a);
    }, set() { return false; }, getPrototypeOf() { return Object.prototype; } });
    own.set(p, what); return p;
  };
  // What the real object answers at once stands in "s" and is refreshed with every line that comes in.
  const AT_ONCE = { Page: ["url", "isClosed", "viewportSize"], Frame: ["url", "name", "isDetached"], Response: ["url", "status", "statusText", "ok", "headers"], Request: ["url", "method", "headers", "postData", "resourceType", "isNavigationRequest"], Download: ["url", "suggestedFilename"], Dialog: ["message", "type", "defaultValue"], APIResponse: ["url", "status", "statusText", "ok", "headers"], FileChooser: ["isMultiple"] };
  const things = new Map();
  const held = (v) => {
    if (v.s) sync.set(v.id, Object.assign(sync.get(v.id) || {}, v.s));
    if (things.has(v.id)) return things.get(v.id);
    const at = AT_ONCE[v.k] || []; const what = { $: "o", id: v.id };
    const part = (name) => new Proxy({}, { get: (_, k) => (typeof k !== "string" || k === "then" ? undefined : (...a) => ask(what, name + "." + k, a)) });
    const p = new Proxy({}, { get(_, k) {
      if (typeof k !== "string" || k === "then" || k === "toJSON") return undefined;
      const s = sync.get(v.id) || {};
      if (at.includes(k)) return () => into(s[k]);
      if (v.k === "Page" || v.k === "Frame") {
        if (CHAIN.has(k)) return (...a) => locator(v.id, [[k, a.map((x) => out(x, false))]]);
        if (k === "keyboard" || k === "mouse" || k === "request" || k === "touchscreen") return part(k);
        if (k === "mainFrame") return () => p;
        if (k === "page") return () => held({ $: "o", id: s.page || v.id, k: "Page" });
        if (k === "frames") return () => (s.frames || []).map(into);
        if (k === "frame") return (q) => (s.frames || []).map(into).find((f) => (typeof q === "string" ? f.name() === q : q.name !== undefined ? f.name() === q.name : q.url instanceof RegExp ? q.url.test(f.url()) : typeof q.url === "string" && f.url() === q.url)) || null;
        if (k === "context") return () => part("context");
        if (k === "on" || k === "once" || k === "off" || k === "removeListener") return (name, fn) => { if (k === "on" || k === "once") ask(what, k, [name, fn]).catch(() => {}); return p; };
        if (k === "setDefaultTimeout" || k === "setDefaultNavigationTimeout") return (ms) => { ask(what, k, [ms]).catch(() => {}); };
      }
      if ((v.k === "Response" || v.k === "Download") && k === "request") return () => into(s.request);
      if (v.k === "Dialog" && k === "page") return () => null;
      return (...a) => ask(what, k, a);
    }, set() { return false; } });
    things.set(v.id, p); own.set(p, what); return p;
  };
  const headersOf = (h) => ({ get: (k) => (h[String(k).toLowerCase()] === undefined ? null : h[String(k).toLowerCase()]), has: (k) => h[String(k).toLowerCase()] !== undefined, entries: () => Object.entries(h)[Symbol.iterator](), forEach: (f) => Object.entries(h).forEach(([k, v]) => f(v, k)) });
  const fetch = async (u, o) => { o = o || {}; const h = {}; for (const [k, v] of o.headers ? (typeof o.headers.entries === "function" ? o.headers.entries() : Object.entries(o.headers)) : []) h[k] = String(v);
    const r = await ask({ $: "o", id: 0 }, "fetch", [String(u), { method: o.method || "GET", headers: h, body: o.body === undefined || o.body === null ? undefined : typeof o.body === "string" || o.body instanceof Uint8Array ? o.body : String(o.body), redirect: o.redirect }]);
    const text = () => ask({ $: "o", id: r.id }, "text", []); return { ok: r.ok, status: r.status, statusText: r.statusText, url: r.url, headers: headersOf(r.headers), text, json: async () => JSON.parse(await text()), arrayBuffer: async () => { const b = await ask({ $: "o", id: r.id }, "body", []); return b.buffer; }, bytes: () => ask({ $: "o", id: r.id }, "body", []) }; };
  const files = {
    /** Keeps a download, or bytes that the code has read, in the folder of webrail. Gives back what goes into the result. */
    save: (what, name) => ask({ $: "o", id: 0 }, "saveFile", [what, name]),
    /** The file that the caller gave for this input, for setInputFiles. */
    given: (name) => { const w = Object.freeze({ file: String(name) }); own.set(w, { $: "g", s: String(name) }); return w; },
  };
  /** Around the one press that changes something. webrail looks at the page before it, and in a rehearsal keeps back what it sends. */
  const sending = async (press) => { if (typeof press !== "function") throw new Error("send takes a function: await send(() => save.click())"); await ask({ $: "o", id: 0 }, "beginSending", []); const v = await press(); await ask({ $: "o", id: 0 }, "endSending", []); return v; };
  const said = []; const line = (a) => { const t = a.map((x) => { try { return typeof x === "string" ? x : JSON.stringify(out(x, true)); } catch { return String(x); } }).join(" "); if (said.length < 200) { said.push(1); send(JSON.stringify({ log: t.slice(0, 2000) })); } };
  const timers = new Map(); let tn = 0;
  const g = globalThis;
  const set = (k, v) => Object.defineProperty(g, k, { value: v, writable: false, configurable: false, enumerable: false });
  set("console", Object.freeze({ log: (...a) => line(a), info: (...a) => line(a), warn: (...a) => line(a), error: (...a) => line(a), debug: (...a) => line(a) }));
  set("setTimeout", (f, ms, ...a) => { const id = ++tn; timers.set(id, () => f(...a)); later(id, Number(ms) || 0); return id; });
  set("clearTimeout", (id) => { timers.delete(id); });
  set("atob", (s) => { let r = ""; for (const b of bytes(s)) r += String.fromCharCode(b); return r; });
  set("btoa", (s) => { s = String(s); const b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i); return base64(b); });
  // URL is not part of the language. Node's own does the work, and only text comes back from it.
  class SearchParams { constructor(init, tell) { this._l = []; this._t = tell; if (typeof init === "string") { const x = JSON.parse(urls("params", init.replace(/^\?/, ""))); this._l = x; } else if (init instanceof SearchParams) this._l = init._l.map((x) => x.slice()); else if (Array.isArray(init)) this._l = init.map(([k, v]) => [String(k), String(v)]); else if (init) this._l = Object.entries(init).map(([k, v]) => [k, String(v)]); }
    get(k) { const x = this._l.find((y) => y[0] === String(k)); return x ? x[1] : null; } getAll(k) { return this._l.filter((y) => y[0] === String(k)).map((y) => y[1]); } has(k) { return this._l.some((y) => y[0] === String(k)); }
    set(k, v) { const i = this._l.findIndex((y) => y[0] === String(k)); if (i < 0) this._l.push([String(k), String(v)]); else { this._l[i][1] = String(v); this._l = this._l.filter((y, j) => j <= i || y[0] !== String(k)); } this._c(); } append(k, v) { this._l.push([String(k), String(v)]); this._c(); } delete(k) { this._l = this._l.filter((y) => y[0] !== String(k)); this._c(); }
    _c() { if (this._t) this._t(this.toString()); } toString() { return urls("string", JSON.stringify(this._l)); } entries() { return this._l[Symbol.iterator](); } keys() { return this._l.map((x) => x[0])[Symbol.iterator](); } values() { return this._l.map((x) => x[1])[Symbol.iterator](); } forEach(f) { this._l.forEach(([k, v]) => f(v, k)); } [Symbol.iterator]() { return this.entries(); } get size() { return this._l.length; } }
  class Address { constructor(u, base) { this._p = JSON.parse(urls("parse", JSON.stringify([String(u), base === undefined ? null : String(base)]))); if (!this._p) throw new TypeError("Invalid URL"); this._s(); }
    _s() { this.searchParams = new SearchParams(this._p.search, (q) => { this._p = JSON.parse(urls("set", JSON.stringify([this._p.href, "search", q]))); }); } toString() { return this._p.href; } toJSON() { return this._p.href; } static canParse(u, b) { try { new Address(u, b); return true; } catch { return false; } } }
  for (const k of ["href", "origin", "protocol", "username", "password", "host", "hostname", "port", "pathname", "search", "hash"]) Object.defineProperty(Address.prototype, k, { get() { return this._p[k]; }, set(v) { this._p = JSON.parse(urls("set", JSON.stringify([this._p.href, k, String(v)]))) || this._p; this._s(); } });
  set("URL", Address); set("URLSearchParams", SearchParams);
  set("structuredClone", (v) => into(JSON.parse(JSON.stringify(out(v, true)))));
  const fail = (e) => { const s = e && e.stack ? String(e.stack) : ""; const at = /saved-code:(\d+)/.exec(s); return { fail: String(e && e.message !== undefined ? e.message : e).slice(0, 4000), name: String((e && e.name) || "Error").slice(0, 60), line: at ? Number(at[1]) : undefined }; };
  const learn = (all) => { for (const [id, s] of Object.entries(all || {})) sync.set(Number(id), Object.assign(sync.get(Number(id)) || {}, s)); };
  return {
    come(text) { const m = JSON.parse(text);
      learn(m.s);
      if (m.timer) { const f = timers.get(m.timer); timers.delete(m.timer); if (f) f(); return; }
      if (m.cb) { const f = callbacks.get(m.cb); Promise.resolve().then(() => f(...m.a.map(into))).then((v) => send(JSON.stringify({ r: m.i, v: out(v, false) })), (e) => send(JSON.stringify({ r: m.i, e: String((e && e.message) || e) }))); return; }
      const w = waiting.get(m.i); if (!w) return; waiting.delete(m.i);
      if (m.e !== undefined) { const e = new Error(m.e); e.name = m.en || "Error"; e.stack = e.name + ": " + m.e + "\n" + String(w.from).split("\n").slice(1).join("\n"); w.no(e); } else w.ok(into(m.v)); },
    start(make, input, pressed, request, s) { learn(JSON.parse(s)); Promise.resolve().then(() => make({ page: held({ $: "o", id: 1, k: "Page" }), input: Object.freeze(JSON.parse(input)), fetch, files, send: sending, pressed: into(JSON.parse(pressed)), request: request === undefined ? null : Object.freeze(JSON.parse(request)) })).then((v) => send(JSON.stringify({ done: out(v === undefined ? null : v, false) })), (e) => send(JSON.stringify(fail(e)))); },
    fail,
  };
})`;

/** The whole program of the process, handed over with `-e`, so that it needs no right to read a file. */
export const INSIDE = String.raw`"use strict";
const vm = require("node:vm"); const U = URL; const P = URLSearchParams; const out = process.stdout; const wait = setTimeout; const quit = process.exit.bind(process);
const say = (t) => { out.write(t + "\n"); };
const parts = (u) => { const o = {}; for (const k of ["href", "origin", "protocol", "username", "password", "host", "hostname", "port", "pathname", "search", "hash"]) o[k] = u[k]; return o; };
const urls = (what, text) => { try { if (what === "params") return JSON.stringify([...new P(text)]); if (what === "string") return new P(JSON.parse(text)).toString(); const [a, b, c] = JSON.parse(text); if (what === "parse") return JSON.stringify(parts(b === null ? new U(a) : new U(a, b))); const u = new U(a); u[b] = c; return JSON.stringify(parts(u)); } catch { return "null"; } };
let lib; let first = true; let rest = ""; let box; let until = 0;
// Nobody ends this process from outside when webrail was ended by force, and code that never pauses would not let it hear of that.
// So every step into the code has an end that is kept outside of its thread: what it does at once, and then its promises.
const turn = new vm.Script("turn()"); const settle = new vm.Script("0"); const gate = Object.create(null); const around = vm.createContext(gate);
const enter = (step) => { gate.turn = step; try { for (const [what, where] of [[turn, around], [settle, box]]) what.runInContext(where, { timeout: Math.max(1, until - Date.now()) }); } catch (e) { if (e && e.code === "ERR_SCRIPT_EXECUTION_TIMEOUT") quit(1); throw e; } };
const later = (id, ms) => { wait(() => enter(() => lib.come(JSON.stringify({ timer: id }))), Math.min(ms, 120000)); };
process.stdin.setEncoding("utf8");
process.stdin.on("end", () => quit(0));
process.stdin.on("data", (d) => { rest += d; let i; while ((i = rest.indexOf("\n")) >= 0) { const l = rest.slice(0, i); rest = rest.slice(i + 1); if (!first) { enter(() => lib.come(l)); continue; } first = false; begin(JSON.parse(l)); } });
function begin({ code, input, pressed, request, s, ms }) {
  until = Date.now() + ms;
  // The last things in this process that could reach out are taken away before the code is read.
  for (const k of ["fetch", "WebSocket", "EventSource", "XMLHttpRequest", "navigator", "Worker", "BroadcastChannel", "WebAssembly"]) try { delete globalThis[k]; } catch {}
  for (const k of ["getBuiltinModule", "binding", "_linkedBinding", "dlopen", "kill", "chdir", "reallyExit"]) try { Object.defineProperty(process, k, { value: undefined }); } catch {}
  box = vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false }, name: "saved", microtaskMode: "afterEvaluate" });
  const say1 = Object.setPrototypeOf((t) => { say(String(t)); }, null); const later1 = Object.setPrototypeOf((a, b) => { later(Number(a), Number(b)); }, null); const urls1 = Object.setPrototypeOf((a, b) => urls(String(a), String(b)), null);
  lib = new vm.Script(LIB).runInContext(box)(say1, later1, urls1);
  let make;
  try { make = new vm.Script(code, { filename: "saved-code" }).runInContext(box, { timeout: 5000 }); } catch (e) { say(JSON.stringify({ fail: String((e && e.message) || e).slice(0, 2000), name: "SyntaxError", line: Number((/saved-code:(\d+)/.exec(String(e && e.stack)) || [])[1]) || undefined })); return; }
  if (typeof make !== "function") { say(JSON.stringify({ fail: "the code has to be: export default async function ({ page, input, fetch, files }) { ... }", name: "SyntaxError" })); return; }
  enter(() => lib.start(make, input, JSON.stringify(pressed === undefined ? null : pressed), request, s));
}
`.replace("LIB)", () => `${JSON.stringify(LIBRARY)})`);
