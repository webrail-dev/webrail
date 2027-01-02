import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import type { VaultBinding } from "../schema/blueprint.js";
import { withExclusiveFileLock } from "../config/user-config.js";
import { keptOut, loadOrCreateKey, type Keychain } from "./key-store.js";

export interface VaultEntryMeta {
  ref: string;
  updatedAt: string;
  byteLength: number;
}

interface EncryptedVaultFile {
  version: 1;
  saltHex: string;
  entries: Record<
    string,
    {
      ivHex: string;
      tagHex: string;
      ciphertextHex: string;
      updatedAt: string;
      byteLength: number;
      /** Optional host/origin allowlist (e.g. ["https://portal.acme.com", "api.acme.com", "*.acme.com"]) so secrets cannot be exfiltrated to untrusted hosts. */
      allowedHosts?: string[];
      /** Version 2 binds `ref` and canonical `allowedHosts` into AES-256-GCM AAD. */
      aadVersion?: 2;
    }
  >;
}

function buildVaultAad(ref: string, allowedHosts?: string[]): Buffer {
  const canonicalHosts = [...(allowedHosts ?? [])]
    .map((h) => h.toLowerCase().trim())
    .filter(Boolean)
    .sort();
  return Buffer.from(`webrail-vault:v2:${ref}:${canonicalHosts.join(",")}`, "utf-8");
}

function isLoopbackHostname(host: string): boolean {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, "");
  return clean === "localhost" || clean === "127.0.0.1" || clean === "::1";
}

function normalizeAllowedEntry(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return "";
  if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
    try {
      const u = new URL(trimmed);
      return u.origin.toLowerCase();
    } catch {
      return trimmed.replace(/\/+$/, "");
    }
  }
  return trimmed.replace(/^www\./, "").replace(/\/+$/, "");
}

function matchesAllowedOriginOrHost(
  allowedEntry: string,
  targetHostOrUrl: string,
): boolean {
  const rawTarget = targetHostOrUrl.trim().toLowerCase();
  if (!rawTarget) return false;

  let targetOrigin: string | null = null;
  let targetProtocol: string | null = null;
  let targetHost: string;
  let targetPort = "";

  if (rawTarget.startsWith("https://") || rawTarget.startsWith("http://")) {
    try {
      const u = new URL(rawTarget);
      targetOrigin = u.origin.toLowerCase();
      targetProtocol = u.protocol.toLowerCase();
      targetHost = u.hostname.toLowerCase().replace(/^www\./, "");
      targetPort = u.port;
    } catch {
      return false;
    }
  } else {
    targetHost = rawTarget.replace(/^www\./, "").split("/")[0] ?? "";
  }

  // Enforce HTTPS for non-loopback full URL targets (never transmit Vault credentials over plaintext HTTP)
  if (targetProtocol === "http:" && !isLoopbackHostname(targetHost)) {
    return false;
  }

  const allowed = normalizeAllowedEntry(allowedEntry);
  if (!allowed) return false;

  // 1) Exact origin match when allowed entry specifies scheme (e.g. "https://api.acme.com:8443")
  if (allowed.startsWith("https://") || allowed.startsWith("http://")) {
    if (targetOrigin) {
      return targetOrigin === allowed;
    }
    try {
      const au = new URL(allowed);
      if (au.port && au.port !== targetPort) return false;
      return targetHost === au.hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      return false;
    }
  }

  // 2) Explicit wildcard subdomain entry (e.g. "*.acme.com")
  if (allowed.startsWith("*.")) {
    const base = allowed.slice(2);
    return Boolean(base) && (targetHost === base || targetHost.endsWith(`.${base}`));
  }

  // 3) Default: exact host match (do NOT implicitly trust arbitrary subdomains!)
  return targetHost === allowed;
}

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/g;

/** Zero digit of each decimal-digit block that NFKC does not already fold to ASCII. */
const UNICODE_ZERO_DIGITS = [
  0x0660, 0x06f0, 0x07c0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0be6, 0x0c66, 0x0ce6, 0x0d66,
  0x0de6, 0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90,
  0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0,
];

function toAsciiDigits(text: string): string {
  return text.replace(/[^\P{Nd}0-9]/gu, (ch) => {
    const cp = ch.codePointAt(0)!;
    const zero = UNICODE_ZERO_DIGITS.find((z) => cp >= z && cp <= z + 9);
    return zero === undefined ? ch : String(cp - zero);
  });
}

function hasCardNetworkPrefix(digits: string): boolean {
  const len = digits.length;
  // Visa
  if (/^4/.test(digits)) return len === 13 || len === 16 || len === 19;
  // American Express
  if (/^3[47]/.test(digits)) return len === 15;
  // UnionPay (17 and 18 digit cards are not issued in practice and collide with numeric IDs)
  if (/^62/.test(digits)) return len === 16 || len === 19;
  // Maestro
  if (/^(?:5018|5020|5038|5893|6304|6759|676[1-3])/.test(digits)) return len >= 16;
  return (
    len === 16 &&
    // Mastercard, Discover, JCB
    /^(?:5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720|6011|64[4-9]|65|352[89]|35[3-8])/.test(digits)
  );
}

function hasValidLuhnCard(digits: string): boolean {
  return hasCardNetworkPrefix(digits) && passesLuhn(digits);
}

function passesLuhn(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Luhn checksum detector used to hard-block plaintext payment card numbers (Zero-PCI).
 * Normalizes NFKC fullwidth digits, strips zero-width characters, and detects separators
 * such as spaces, hyphens, dots, slashes, underscores, or single-letter obfuscation.
 */
export function isLikelyPaymentCard(value: string): boolean {
  const normalized = toAsciiDigits(value.normalize("NFKC").replace(ZERO_WIDTH_RE, ""));
  // Diners Club is 14 digits, the same length as many product and variant IDs, so it only counts
  // when written the way it is printed on the card (4-6-4).
  for (const m of normalized.matchAll(/(?<!\d)(3(?:0[0-59]|[689]\d)\d)[ .\-](\d{6})[ .\-](\d{4})(?!\d)/g)) {
    if (passesLuhn(m[1]! + m[2]! + m[3]!)) return true;
  }
  // Runs too long to be a card: check for one glued to the start or the end of the run.
  for (const m of normalized.matchAll(/\d{20,}/g)) {
    for (const len of [15, 16]) {
      if (hasValidLuhnCard(m[0].slice(0, len)) || hasValidLuhnCard(m[0].slice(-len))) return true;
    }
  }
  // 1) Check clean contiguous digit runs first (so preceding `:4321/` ports never gobble a PAN!)
  const contiguous = normalized.match(/\d{13,19}/g);
  if (contiguous) {
    for (const digits of contiguous) {
      if (hasValidLuhnCard(digits)) return true;
    }
  }
  // 2) Sliding-window digit-token scan so preceding numeric prefixes (e.g. "HTTP 400 4111 1111 1111 1111")
  // NEVER gobble into the PAN and defeat Luhn checksum detection
  const digitTokenRe = /\d+/g;
  const tokens: Array<{ digits: string; start: number; end: number }> = [];
  let tm: RegExpExecArray | null;
  while ((tm = digitTokenRe.exec(normalized)) !== null) {
    tokens.push({ digits: tm[0], start: tm.index, end: tm.index + tm[0].length });
  }
  for (let i = 0; i < tokens.length; i++) {
    const tokI = tokens[i]!;
    if (tokI.digits.length >= 13 && tokI.digits.length <= 19 && hasValidLuhnCard(tokI.digits)) {
      return true;
    }
    // Check both full token i and adjoining-prefix suffixes (e.g. "74111 1111 1111 1111", "4004111 1111 1111 1111")
    const minStartOff = tokI.digits.length > 6 ? tokI.digits.length - 6 : 0;
    for (let startOff = minStartOff; startOff < tokI.digits.length; startOff++) {
      const firstPart = tokI.digits.slice(startOff);
      if (firstPart.length > 19) continue;
      let acc = firstPart;
      for (let j = i + 1; j < tokens.length; j++) {
        const gap = normalized.slice(tokens[j - 1]!.end, tokens[j]!.start);
        // Only bridge standard card separators (space/hyphen/dot/slash/underscore) so hex UUIDs never false-positive
        if (!/^[\s.\-/_]{1,2}$/.test(gap)) break;
        const tokJ = tokens[j]!;
        if (acc.length + tokJ.digits.length <= 19) {
          acc += tokJ.digits;
          if (acc.length >= 13 && hasValidLuhnCard(acc)) return true;
        } else {
          // Check adjoining trailing-suffix prefix (e.g. "4111 1111 1111 11119")
          const maxPre = Math.min(tokJ.digits.length, 19 - acc.length);
          for (let preLen = 1; preLen <= maxPre; preLen++) {
            const cand = acc + tokJ.digits.slice(0, preLen);
            if (cand.length >= 13 && hasValidLuhnCard(cand)) return true;
          }
          break;
        }
      }
    }
  }
  // 3) Check obfuscated digit runs separated by dots, slashes, underscores, or single letters
  // Strip standard RFC-4122 hex UUIDs first so legitimate UUIDs (e.g. 222c8e21-72a2-4124-992f-0386c8a2b4f8)
  // NEVER false-positive as obfuscated MasterCard/Visa PANs
  const withoutUuids = normalized.replace(
    /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
    " ",
  )
    // The same for the fingerprints that sites hand out with their forms (MD5, SHA-1, SHA-256): one in two hundred
    // would pass for a card with letters in it. Four letters at least, so that a card with a few is still found.
    .replace(/\b(?=(?:\d*[a-f]){4})(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})\b/gi, " ");
  const candidates = withoutUuids.match(/(?:\d(?:[\s.\-/_]|(?<=\d)[a-zA-Z](?=\d))?){13,19}/g);
  if (candidates) {
    for (const raw of candidates) {
      const digits = raw.replace(/\D/g, "");
      if (hasValidLuhnCard(digits)) return true;
    }
  }
  // 4) Fallback for short standalone input strings whose digits form a valid Luhn PAN
  if (withoutUuids.trim().length > 0 && withoutUuids.length <= 40) {
    const allDigits = withoutUuids.replace(/\D/g, "");
    if (allDigits.length >= 13 && allDigits.length <= 19 && hasValidLuhnCard(allDigits)) {
      return true;
    }
  }
  return false;
}

function assertNotSymlink(target: string): void {
  const stat = fs.lstatSync(target, { throwIfNoEntry: false });
  if (stat?.isSymbolicLink()) {
    throw new Error(`VAULT_PATH_INVALID: "${target}" must not be a symbolic link.`);
  }
}

/** Writes a private file through a fresh temp file so readers never see a partial secret. */
function writeSecretFile(target: string, content: string): void {
  assertNotSymlink(target);
  const tmp = `${target}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    const fd = fs.openSync(tmp, "wx", 0o600);
    try {
      fs.writeFileSync(fd, content, { encoding: "utf-8" });
      // It can be the only copy of a key right after this.
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, target);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
}

const defaultVaultDir = (): string => path.join(os.homedir(), ".webrail");

/** Names of the passwords and passkeys saved by `webrail login`. Only a sign-in may read them. */
export const SIGN_IN_REF_PREFIX = "webrail-login.";

/**
 * Local Encrypted Credential Vault (Zero-Knowledge at Rest & Zero-LLM Exposure):
 * - Secrets live strictly on the user's machine/VPC encrypted with AES-256-GCM.
 * - Blueprints reference secrets symbolically via `vaultBindings` (`vaultRef`).
 * - Secrets are injected into outbound HTTP requests in-memory only and scrubbed from all logs.
 * - Payment card numbers (PAN) are strictly rejected (Zero-PCI).
 */
export class LocalBlindVault {
  private readonly vaultPath: string;
  private readonly keyPath: string;
  private readonly passphraseOverride?: string;
  private readonly keychain?: Keychain | null;
  private derivedKeyCache: { cacheKey: string; derived: Buffer } | null = null;

  constructor(opts?: {
    vaultPath?: string;
    keyPath?: string;
    passphrase?: string;
    /** Where the key is kept on a Mac. Null keeps it in the key file. Default: the login keychain. */
    keychain?: Keychain | null;
  }) {
    this.keychain = opts?.keychain;
    const dir = opts?.vaultPath ? path.dirname(opts.vaultPath) : defaultVaultDir();
    this.vaultPath =
      opts?.vaultPath ??
      process.env.WEBRAIL_VAULT_PATH ??
      path.join(dir, "vault.enc.json");
    this.keyPath =
      opts?.keyPath ??
      path.join(path.dirname(this.vaultPath), "vault.key");
    this.passphraseOverride = opts?.passphrase ?? process.env.WEBRAIL_VAULT_PASSPHRASE;
  }

  private ensureKeyMaterial(): string {
    if (this.passphraseOverride && this.passphraseOverride.trim().length > 0) {
      return this.passphraseOverride;
    }
    fs.mkdirSync(path.dirname(this.keyPath), { recursive: true, mode: 0o700 });
    return loadOrCreateKey({
      name: "vault",
      keyPath: this.keyPath,
      keychain: this.keychain,
      readFile: () => this.readKeyFile(),
      writeFile: (content) => writeSecretFile(this.keyPath, content),
      hasData: () => Object.keys(this.readFile().entries).length > 0,
    });
  }

  private readKeyFile(): string | null {
    assertNotSymlink(this.keyPath);
    if (!fs.existsSync(this.keyPath)) return null;
    const content = fs.readFileSync(this.keyPath, "utf-8").trim();
    if (!content) {
      throw new Error(`VAULT_KEY_INVALID: Vault key "${this.keyPath}" is empty.`);
    }
    return content;
  }

  /** Serializes read-modify-write so concurrent saves never drop each other's entries. */
  private withVaultLock<T>(fn: () => T): T {
    assertNotSymlink(this.vaultPath);
    return withExclusiveFileLock(this.vaultPath, fn, { timeoutMs: 5000 });
  }

  private readFile(): EncryptedVaultFile {
    if (!fs.existsSync(this.vaultPath)) {
      return {
        version: 1,
        saltHex: crypto.randomBytes(16).toString("hex"),
        entries: {},
      };
    }
    return JSON.parse(fs.readFileSync(this.vaultPath, "utf-8")) as EncryptedVaultFile;
  }

  private writeFile(data: EncryptedVaultFile): void {
    fs.mkdirSync(path.dirname(this.vaultPath), { recursive: true, mode: 0o700 });
    writeSecretFile(this.vaultPath, JSON.stringify(data, null, 2) + "\n");
  }

  private deriveKey(saltHex: string): Buffer {
    const secret = this.ensureKeyMaterial();
    const materialHash = crypto
      .createHash("sha256")
      .update(secret)
      .update(":")
      .update(saltHex)
      .digest("hex");
    if (this.derivedKeyCache && this.derivedKeyCache.cacheKey === materialHash) {
      return this.derivedKeyCache.derived;
    }
    const derived = crypto.scryptSync(secret, Buffer.from(saltHex, "hex"), 32);
    this.derivedKeyCache = { cacheKey: materialHash, derived };
    return derived;
  }

  set(
    ref: string,
    plaintextValue: string,
    opts?: {
      allowedHosts?: string[];
      /** Save without a host allowlist; only the blueprint-domain check then limits the target. */
      allowAnyHost?: boolean;
    },
  ): VaultEntryMeta {
    if (!/^[a-zA-Z0-9._-]+$/.test(ref)) {
      throw new Error(`Invalid vault ref "${ref}". Use alphanumeric, dot, dash, or underscore.`);
    }
    if (!plaintextValue || plaintextValue.length === 0) {
      throw new Error("Vault value cannot be empty.");
    }
    if (isLikelyPaymentCard(plaintextValue)) {
      throw new Error(
        "ZERO_PCI_BLOCKED: Payment card numbers cannot be stored in Webrail Vault. Use checkoutHandoff or tokenized payment providers instead.",
      );
    }

    const allowedHosts = opts?.allowedHosts
      ?.map((h) => normalizeAllowedEntry(h))
      .filter(Boolean);
    if (!allowedHosts?.length && opts?.allowAnyHost !== true) {
      throw new Error(
        `VAULT_HOST_REQUIRED: Pass allowedHosts for "${ref}" (for example { allowedHosts: ["api.example.com"] }) so the secret can only be sent there, or allowAnyHost: true to rely on the blueprint's own domain check.`,
      );
    }

    return this.withVaultLock(() => {
      const file = this.readFile();
      const key = this.deriveKey(file.saltHex);
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
      cipher.setAAD(buildVaultAad(ref, allowedHosts));
      const encrypted = Buffer.concat([
        cipher.update(plaintextValue, "utf-8"),
        cipher.final(),
      ]);
      const tag = cipher.getAuthTag();
      const updatedAt = new Date().toISOString();
      const byteLength = Buffer.byteLength(plaintextValue, "utf-8");

      file.entries[ref] = {
        ivHex: iv.toString("hex"),
        tagHex: tag.toString("hex"),
        ciphertextHex: encrypted.toString("hex"),
        updatedAt,
        byteLength,
        aadVersion: 2,
        ...(allowedHosts && allowedHosts.length > 0 ? { allowedHosts } : {}),
      };
      this.writeFile(file);
      return { ref, updatedAt, byteLength };
    });
  }

  /** Hosts this secret may be sent to; empty when it was saved without an allowlist. */
  getAllowedHosts(ref: string): string[] {
    const entries = this.readFile().entries;
    return Object.hasOwn(entries, ref) ? [...(entries[ref]!.allowedHosts ?? [])] : [];
  }

  private decryptEntry(
    ref: string,
    entry: EncryptedVaultFile["entries"][string],
    saltHex: string,
  ): string {
    const key = this.deriveKey(saltHex);
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      key,
      Buffer.from(entry.ivHex, "hex"),
    );
    if (entry.aadVersion === 2) {
      decipher.setAAD(buildVaultAad(ref, entry.allowedHosts));
    }
    decipher.setAuthTag(Buffer.from(entry.tagHex, "hex"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(entry.ciphertextHex, "hex")),
      decipher.final(),
    ]);
    return decrypted.toString("utf-8");
  }

  get(ref: string): string | undefined {
    const file = this.readFile();
    const entry = file.entries[ref];
    if (!entry) return undefined;
    return this.decryptEntry(ref, entry, file.saltHex);
  }

  list(): VaultEntryMeta[] {
    // Listing needs no key, but it is what a person runs to bring the key back to its file.
    if (keptOut() && fs.existsSync(this.keyPath) && fs.existsSync(this.vaultPath)) this.ensureKeyMaterial();
    const file = this.readFile();
    return Object.entries(file.entries)
      .map(([ref, e]) => ({
        ref,
        updatedAt: e.updatedAt,
        byteLength: e.byteLength,
      }))
      .sort((a, b) => a.ref.localeCompare(b.ref));
  }

  delete(ref: string): boolean {
    return this.withVaultLock(() => {
      const file = this.readFile();
      if (!Object.hasOwn(file.entries, ref)) return false;
      delete file.entries[ref];
      this.writeFile(file);
      return true;
    });
  }

  /**
   * Resolves only the symbolic bindings declared in a blueprint into ephemeral in-memory headers/params.
   * Enforces host-scoped secret isolation when `targetHost` and `entry.allowedHosts` are configured
   * so an untrusted blueprint cannot exfiltrate local secrets to an unrelated host.
   * What `webrail login` saved is refused on every host unless `forSignIn` is set: a password or a
   * private key has no place in the request of an action.
   */
  resolveBindings(
    bindings: VaultBinding[],
    targetHostOrUrl?: string,
    opts: { forSignIn?: boolean } = {},
  ): {
    headers: Record<string, string>;
    queryParams: Record<string, string>;
    redactionValues: string[];
    missingRefs: string[];
    blockedHostRefs: string[];
  } {
    const file = this.readFile();
    const headers: Record<string, string> = {};
    const queryParams: Record<string, string> = {};
    const redactionValues: string[] = [];
    const missingRefs: string[] = [];
    const blockedHostRefs: string[] = [];
    const rawTarget = targetHostOrUrl?.trim();

    for (const b of bindings) {
      const entry = file.entries[b.vaultRef];
      if (!entry) {
        missingRefs.push(b.vaultRef);
        continue;
      }
      if (b.vaultRef.startsWith(SIGN_IN_REF_PREFIX) && !opts.forSignIn) {
        blockedHostRefs.push(b.vaultRef);
        continue;
      }
      // Enforce host/origin allowlist BEFORE decryption/release; fail-closed if target is missing
      if (entry.allowedHosts && entry.allowedHosts.length > 0) {
        if (!rawTarget) {
          blockedHostRefs.push(b.vaultRef);
          continue;
        }
        const hostAllowed = entry.allowedHosts.some((allowed) =>
          matchesAllowedOriginOrHost(allowed, rawTarget),
        );
        if (!hostAllowed) {
          blockedHostRefs.push(b.vaultRef);
          continue;
        }
      } else if (rawTarget && rawTarget.toLowerCase().startsWith("http://")) {
        // Even without explicit allowedHosts, refuse plaintext HTTP to non-loopback targets
        try {
          const u = new URL(rawTarget);
          if (!isLoopbackHostname(u.hostname)) {
            blockedHostRefs.push(b.vaultRef);
            continue;
          }
        } catch {
          blockedHostRefs.push(b.vaultRef);
          continue;
        }
      }

      const value = this.decryptEntry(b.vaultRef, entry, file.saltHex);
      redactionValues.push(value);
      const formatted = `${b.prefix ?? ""}${value}`;
      if (b.header) {
        headers[b.header] = formatted;
      }
      if (b.queryParam) {
        queryParams[b.queryParam] = formatted;
      }
    }

    return { headers, queryParams, redactionValues, missingRefs, blockedHostRefs };
  }
}

export const REDACTION_MARKER = "[REDACTED_VAULT]";
/** Below this length a value matches ordinary words, so only whole-token matches are replaced. */
const MIN_SUBSTRING_SECRET_LENGTH = 4;

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Every form in which a server commonly echoes a value back: URL, form, JSON, HTML and base64. */
function secretVariants(secret: string): string[] {
  const variants = new Set<string>([secret]);
  try {
    const percent = encodeURIComponent(secret);
    variants.add(percent);
    // encodeURIComponent leaves !'()* alone; other encoders do not.
    const strict = percent.replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
    variants.add(strict);
    variants.add(strict.replace(/%20/g, "+"));
    variants.add(encodeURI(secret));
  } catch {
    // lone surrogates cannot be percent-encoded
  }
  const json = JSON.stringify(secret).slice(1, -1);
  variants.add(json);
  variants.add(json.replace(/\//g, "\\/"));
  variants.add(
    secret
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;"),
  );
  if (secret.length >= 8) {
    const bytes = Buffer.from(secret, "utf-8");
    for (const encoding of ["base64", "base64url", "hex"] as const) {
      variants.add(bytes.toString(encoding).replace(/=+$/, ""));
    }
  }
  return [...variants];
}

/**
 * Builds a reusable redactor for a set of secret values. Longer values are matched first, so a
 * secret that contains another one is never left half visible.
 */
export function createSecretRedactor(secrets: readonly string[]): (text: string) => string {
  const pattern = patternOf(secrets);
  return pattern ? (text) => text.replace(pattern, REDACTION_MARKER) : (text) => text;
}

/** Where they stand in a text, in the same spellings. */
export function findSecrets(text: string, secrets: readonly string[]): { from: number; to: number }[] {
  const pattern = patternOf(secrets);
  return pattern ? [...text.matchAll(pattern)].map((m) => ({ from: m.index, to: m.index + m[0].length })) : [];
}

function patternOf(secrets: readonly string[]): RegExp | null {
  const long = new Set<string>();
  const short = new Set<string>();
  for (const secret of secrets) {
    if (!secret) continue;
    if (secret.length < MIN_SUBSTRING_SECRET_LENGTH) short.add(secret);
    else for (const variant of secretVariants(secret)) long.add(variant);
  }
  const byLength = (a: string, b: string): number => b.length - a.length;
  const sources = [
    // Percent escapes are matched in either hex case.
    ...[...long]
      .sort(byLength)
      .map((v) =>
        escapeRegExp(v).replace(/%([0-9A-Fa-f]{2})/g, (_m, hex: string) =>
          `%${[...hex].map((c) => (/[a-f]/i.test(c) ? `[${c.toLowerCase()}${c.toUpperCase()}]` : c)).join("")}`,
        ),
      ),
    ...[...short].sort(byLength).map((v) => `(?<![\\p{L}\\p{N}])${escapeRegExp(v)}(?![\\p{L}\\p{N}])`),
  ];
  return sources.length === 0 ? null : new RegExp(sources.join("|"), "gu");
}

/** Session cookies also hold plain settings ("dark", "en-US"); only token-like values are secrets. */
export function isOpaqueTokenValue(value: string): boolean {
  return value.length >= 24 || (value.length >= 12 && /\d/.test(value) && /[a-z]/i.test(value));
}

export function redactSecrets(text: string, secrets: readonly string[]): string {
  return createSecretRedactor(secrets)(text);
}

/** Applies `redact` to every string (keys included) of a JSON-like value without mutating it. */
export function redactDeep<T>(value: T, redact: (text: string) => string): T {
  const visit = (node: unknown): unknown => {
    if (typeof node === "string") return redact(node);
    if (Array.isArray(node)) return node.map(visit);
    if (node && typeof node === "object" && Object.getPrototypeOf(node) === Object.prototype) {
      return Object.fromEntries(Object.entries(node).map(([k, v]) => [redact(k), visit(v)]));
    }
    return node;
  };
  return visit(value) as T;
}
