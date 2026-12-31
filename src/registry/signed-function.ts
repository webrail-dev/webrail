import { createHash, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { z } from "zod";
import { scopeFromName } from "./address-scope.js";
import { siteOf } from "./site-shelf.js";
import { normalizeDomain } from "./store.js";

/**
 * A function that is handed to everybody. webrail has written it itself, has run it twice with values of its own, and has
 * signed it afterwards. Nobody else's code gets here. What the form has no field for cannot be said: it changes nothing,
 * uses no sign-in, opens no browser and touches no file.
 */
const NAME = z.string().regex(/^[a-z][a-z0-9_]{0,39}$/);
const FIELD = z.string().regex(/^[A-Za-z]\w{0,39}$/);
/** One plain line. The agent of another person reads it, so there is no room for more than what the thing is. */
const LINE = z.string().max(120).regex(/^[\x20-\x7e]+$/);
/** As a person would write it, in any language: `Łętowice`. It is no place for a sentence of the site. */
const VALUE = z.string().max(60).regex(/^[\p{L}\p{M}\p{N} .,:/+()'\u2019\u00ab\u00bb\u201c-\u201e&_-]*$/u);
const isPublicHost = (host: string): boolean => /^[a-z0-9.-]{1,253}$/.test(host) && siteOf(host) !== null && scopeFromName(host) !== "internal";
const FORM = z.strictObject({
  form: z.literal(1),
  domain: z.string().refine((d) => isPublicHost(d) && normalizeDomain(d) === d),
  name: NAME,
  /** One more each time it is written anew. */
  version: z.number().int().positive(),
  about: LINE,
  inputs: z.record(FIELD, z.strictObject({ about: LINE.optional(), optional: z.boolean().optional() })),
  /** Values with which it was right. They are webrail's own. */
  example: z.record(FIELD, z.union([VALUE, z.number(), z.boolean()])),
  /** The fields that every answer has. A name with "?" may be missing. */
  returns: z.array(z.string().regex(/^[A-Za-z]\w{0,39}\??$/)).min(1).max(60),
  code: z.string().min(1).max(60_000),
  /** Every host that it asked while it was tried. It gets to no other one. */
  asks: z.array(z.string().refine((ask) => ask.startsWith("GET ") && isPublicHost(ask.slice(4)))).min(1).max(20),
  checkedAt: z.iso.datetime(),
}).refine((f) => Object.keys(f.example).every((k) => Object.hasOwn(f.inputs, k)) && Object.entries(f.inputs).every(([k, v]) => v.optional || Object.hasOwn(f.example, k)))
  // It reads the one site that it is for.
  .refine((f) => f.asks.every((ask) => siteOf(ask.slice(4)) === siteOf(f.domain)));
export type SharedFunction = z.infer<typeof FORM>;

/** `signed` is the text itself, so that nobody has to agree on how it is written down. */
export interface SignedFunction {
  signed: string;
  signature: string;
  /** Which key it was signed with (`keyName`). */
  key: string;
}
export type PublicKeys = ReadonlyMap<string, KeyObject>;

/** Public keys of webrail, as base64 of their SPKI form. The private half is on no server and in no repository. */
const TRUSTED: readonly string[] = ["MCowBQYDK2VwAyEAHEqlVeYjDnhWvubPdcGEtK443Q2rdD7EgCzJc/aZwsg="];

export const keyName = (key: KeyObject): string => createHash("sha256").update((key.type === "public" ? key : createPublicKey(key)).export({ type: "spki", format: "der" })).digest("hex").slice(0, 16);
export const keysOf = (keys: readonly KeyObject[]): PublicKeys => new Map(keys.map((key) => [keyName(key), key]));
let trusted: PublicKeys | undefined;
export const trustedKeys = (): PublicKeys => (trusted ??= keysOf(TRUSTED.map((key) => createPublicKey({ key: Buffer.from(key, "base64"), type: "spki", format: "der" }))));

/** What is signed for something else is never taken for a function. */
const bytesOf = (signed: string): Buffer => Buffer.from(`webrail function\n${signed}`, "utf8");
/** What a signed text is called when it is taken back. */
export const hashOf = ({ signed }: Pick<SignedFunction, "signed">): string => createHash("sha256").update(signed).digest("hex");

/** Throws when something does not fit the form, so nothing is signed that nobody would take. */
export function signFunction(f: SharedFunction, privateKey: KeyObject): SignedFunction {
  const signed = JSON.stringify(FORM.parse(f));
  return { signed, signature: sign(null, bytesOf(signed), privateKey).toString("base64"), key: keyName(privateKey) };
}

/** What stands in it, or null when it was not signed by one of these keys word for word. */
export function openFunction(sent: unknown, keys: PublicKeys = trustedKeys()): SharedFunction | null {
  const { signed, signature, key } = (sent ?? {}) as Partial<Record<keyof SignedFunction, unknown>>;
  if (typeof signed !== "string" || typeof signature !== "string" || typeof key !== "string" || signed.length > 100_000) return null;
  const known = keys.get(key);
  if (known?.asymmetricKeyType !== "ed25519" || !verify(null, bytesOf(signed), known, Buffer.from(signature, "base64"))) return null;
  try {
    return FORM.parse(JSON.parse(signed));
  } catch {
    return null;
  }
}

/** The hosts of these addresses, in the form of `asks`. Also where a site has led on to. */
export const asksOf = (addresses: readonly string[]): string[] => [...new Set(addresses.map((address) => `GET ${new URL(address).hostname}`))].sort();
