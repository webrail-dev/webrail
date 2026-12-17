import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import type { VaultBinding } from "../schema/blueprint.js";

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

function hasValidLuhnCard(digits: string): boolean {
  const validNetworkLength =
    (/^4/.test(digits) && (digits.length === 13 || digits.length === 16 || digits.length === 19)) ||
    (/^(?:5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720)/.test(digits) && digits.length === 16) ||
    (/^3[47]/.test(digits) && digits.length === 15) ||
    (/^(?:6011|65)/.test(digits) && digits.length === 16);
  if (!validNetworkLength) return false;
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
  const normalized = value.normalize("NFKC").replace(ZERO_WIDTH_RE, "");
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
  );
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

const DEFAULT_VAULT_DIR = path.join(os.homedir(), ".webrail");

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
  private derivedKeyCache: { cacheKey: string; derived: Buffer } | null = null;

  constructor(opts?: {
    vaultPath?: string;
    keyPath?: string;
    passphrase?: string;
  }) {
    const dir = opts?.vaultPath ? path.dirname(opts.vaultPath) : DEFAULT_VAULT_DIR;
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
    if (fs.existsSync(this.keyPath)) {
      return fs.readFileSync(this.keyPath, "utf-8").trim();
    }
    const generated = crypto.randomBytes(32).toString("hex");
    fs.writeFileSync(this.keyPath, generated + "\n", { encoding: "utf-8", mode: 0o600 });
    return generated;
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
    const tmp = `${this.vaultPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", {
      encoding: "utf-8",
      mode: 0o600,
    });
    fs.renameSync(tmp, this.vaultPath);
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
    opts?: { allowedHosts?: string[] },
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

    const file = this.readFile();
    const key = this.deriveKey(file.saltHex);
    const iv = crypto.randomBytes(12);
    const allowedHosts = opts?.allowedHosts
      ?.map((h) => normalizeAllowedEntry(h))
      .filter(Boolean);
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
    const file = this.readFile();
    if (!(ref in file.entries)) return false;
    delete file.entries[ref];
    this.writeFile(file);
    return true;
  }

  /**
   * Resolves only the symbolic bindings declared in a blueprint into ephemeral in-memory headers/params.
   * Enforces host-scoped secret isolation when `targetHost` and `entry.allowedHosts` are configured
   * so an untrusted blueprint cannot exfiltrate local secrets to an unrelated host.
   */
  resolveBindings(
    bindings: VaultBinding[],
    targetHostOrUrl?: string,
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

export function redactSecrets(text: string, secrets: string[]): string {
  let out = text;
  for (const s of secrets) {
    if (s && s.length >= 4) {
      out = out.split(s).join("[REDACTED_VAULT]");
    }
  }
  return out;
}
