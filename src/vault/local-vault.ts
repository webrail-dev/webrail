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
      /** Optional host allowlist (e.g. ["portal.acme.com"]) so secrets cannot be exfiltrated to untrusted hosts. */
      allowedHosts?: string[];
    }
  >;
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
  // Match digit runs separated by whitespace, hyphens, dots, slashes, underscores, or single obfuscating letters
  const candidates = normalized.match(/(?:\d(?:[\s.\-/_]|(?<=\d)[a-zA-Z](?=\d))?){13,19}/g);
  if (candidates) {
    for (const raw of candidates) {
      const digits = raw.replace(/\D/g, "");
      if (hasValidLuhnCard(digits)) return true;
    }
  }
  // Fallback for short standalone input strings whose digits form a valid Luhn PAN
  if (normalized.length <= 40) {
    const allDigits = normalized.replace(/\D/g, "");
    if (allDigits.length >= 13 && allDigits.length <= 19 && hasValidLuhnCard(allDigits)) {
      return true;
    }
  }
  return false;
}

const DEFAULT_VAULT_DIR = path.join(os.homedir(), ".webrail");

/**
 * Blind Local Vault (Zero-Knowledge at Rest & Zero-LLM Exposure):
 * - Secrets live strictly on the user's machine/VPC encrypted with AES-256-GCM.
 * - Blueprints reference secrets symbolically via `vaultBindings` (`vaultRef`).
 * - Secrets are injected into outbound HTTP requests in-memory only and scrubbed from all logs.
 * - Payment card numbers (PAN) are strictly rejected (Zero-PCI).
 */
export class LocalBlindVault {
  private readonly vaultPath: string;
  private readonly keyPath: string;
  private readonly passphraseOverride?: string;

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
    return crypto.scryptSync(secret, Buffer.from(saltHex, "hex"), 32);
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
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const encrypted = Buffer.concat([
      cipher.update(plaintextValue, "utf-8"),
      cipher.final(),
    ]);
    const tag = cipher.getAuthTag();
    const updatedAt = new Date().toISOString();
    const byteLength = Buffer.byteLength(plaintextValue, "utf-8");
    const allowedHosts = opts?.allowedHosts
      ?.map((h) => h.toLowerCase().trim().replace(/^www\./, ""))
      .filter(Boolean);

    file.entries[ref] = {
      ivHex: iv.toString("hex"),
      tagHex: tag.toString("hex"),
      ciphertextHex: encrypted.toString("hex"),
      updatedAt,
      byteLength,
      ...(allowedHosts && allowedHosts.length > 0 ? { allowedHosts } : {}),
    };
    this.writeFile(file);
    return { ref, updatedAt, byteLength };
  }

  get(ref: string): string | undefined {
    const file = this.readFile();
    const entry = file.entries[ref];
    if (!entry) return undefined;
    const key = this.deriveKey(file.saltHex);
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      key,
      Buffer.from(entry.ivHex, "hex"),
    );
    decipher.setAuthTag(Buffer.from(entry.tagHex, "hex"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(entry.ciphertextHex, "hex")),
      decipher.final(),
    ]);
    return decrypted.toString("utf-8");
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
    targetHost?: string,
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
    const cleanTarget = targetHost?.toLowerCase().trim().replace(/^www\./, "");

    for (const b of bindings) {
      const entry = file.entries[b.vaultRef];
      const value = this.get(b.vaultRef);
      if (value === undefined || !entry) {
        missingRefs.push(b.vaultRef);
        continue;
      }
      if (entry.allowedHosts && entry.allowedHosts.length > 0 && cleanTarget) {
        const hostAllowed = entry.allowedHosts.some(
          (allowed) => cleanTarget === allowed || cleanTarget.endsWith(`.${allowed}`),
        );
        if (!hostAllowed) {
          blockedHostRefs.push(b.vaultRef);
          continue;
        }
      }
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
