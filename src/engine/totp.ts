import crypto from "node:crypto";

export type TotpAlgorithm = "sha1" | "sha256" | "sha512";
export type TotpDigits = 6 | 7 | 8;

export interface TotpOptions {
  nowMs?: number;
  periodSec?: number;
  digits?: TotpDigits;
  algorithm?: TotpAlgorithm;
}

export interface TotpResult {
  code: string;
  remainingSec: number;
  periodSec: number;
  counter: number;
  digits: TotpDigits;
  algorithm: TotpAlgorithm;
}

export interface ParsedTotpSpec {
  secret: string;
  periodSec: number;
  digits: TotpDigits;
  algorithm: TotpAlgorithm;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const EXPECTED_BASE32_PAD_BY_REM: Readonly<Record<number, number>> = {
  0: 0,
  2: 6,
  4: 4,
  5: 3,
  7: 1,
};

function validateTotpAlgorithm(raw: unknown): TotpAlgorithm {
  if (typeof raw === "string") {
    const lower = raw.trim().toLowerCase();
    if (lower === "sha1" || lower === "sha256" || lower === "sha512") {
      return lower;
    }
  }
  throw new Error(
    `INVALID_TOTP_PARAM: Unsupported TOTP algorithm "${String(raw)}" (supported: SHA1, SHA256, SHA512).`,
  );
}

function validateTotpDigits(raw: unknown): TotpDigits {
  if (raw === 6 || raw === 7 || raw === 8) {
    return raw;
  }
  throw new Error(
    `INVALID_TOTP_PARAM: Unsupported TOTP digits "${String(raw)}" (supported: 6, 7, 8).`,
  );
}

function validateTotpPeriodSec(raw: unknown): number {
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 1 && raw <= 300) {
    return raw;
  }
  throw new Error(
    `INVALID_TOTP_PARAM: Unsupported TOTP period "${String(raw)}" (must be a finite integer between 1 and 300).`,
  );
}

function validateTotpWindow(raw: unknown): number {
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 0 && raw <= 3) {
    return raw;
  }
  throw new Error(
    `INVALID_TOTP_PARAM: Unsupported TOTP window "${String(raw)}" (must be a finite integer between 0 and 3).`,
  );
}

function validateTotpNowMs(raw: unknown): number {
  if (typeof raw === "number" && Number.isFinite(raw) && raw >= 0) {
    return raw;
  }
  throw new Error(
    `INVALID_TOTP_PARAM: Unsupported TOTP timestamp "${String(raw)}" (must be a finite non-negative number).`,
  );
}

/**
 * Decodes an RFC 4648 section 6 Base32 secret strictly (case-insensitive, ignores spaces/hyphens,
 * validates allowed length residues, exact trailing '=' padding counts, and zeroed trailing bits).
 */
export function decodeBase32(rawSecret: string): Buffer {
  if (typeof rawSecret !== "string") {
    throw new Error("INVALID_TOTP_SECRET: TOTP Base32 secret must be a string.");
  }
  const normalized = rawSecret.replace(/[\s-]+/g, "").toUpperCase();
  if (!normalized) {
    throw new Error("INVALID_TOTP_SECRET: TOTP Base32 secret cannot be empty.");
  }
  if (/[^A-Z2-7=]/.test(normalized)) {
    throw new Error("INVALID_TOTP_SECRET: Secret contains non-Base32 characters.");
  }

  const firstPadIdx = normalized.indexOf("=");
  let unpadded: string;
  let padCount: number;
  if (firstPadIdx !== -1) {
    const padSuffix = normalized.slice(firstPadIdx);
    if (!/^=+$/.test(padSuffix)) {
      throw new Error("INVALID_TOTP_SECRET: Embedded Base32 padding is not permitted.");
    }
    unpadded = normalized.slice(0, firstPadIdx);
    padCount = padSuffix.length;
  } else {
    unpadded = normalized;
    padCount = 0;
  }

  if (!unpadded) {
    throw new Error("INVALID_TOTP_SECRET: TOTP Base32 secret cannot be empty.");
  }

  const rem = unpadded.length % 8;
  const expectedPad = EXPECTED_BASE32_PAD_BY_REM[rem];
  if (expectedPad === undefined) {
    throw new Error(
      `INVALID_TOTP_SECRET: Invalid Base32 secret length (length mod 8 = ${rem} is not permitted by RFC 4648).`,
    );
  }
  if (padCount > 0 && (normalized.length % 8 !== 0 || padCount !== expectedPad)) {
    throw new Error(
      `INVALID_TOTP_SECRET: Invalid Base32 padding (expected ${expectedPad} '=' characters for length mod 8 = ${rem}, got ${padCount}).`,
    );
  }

  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (let i = 0; i < unpadded.length; i++) {
    const ch = unpadded[i]!;
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error("INVALID_TOTP_SECRET: Secret contains non-Base32 characters.");
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bits > 0) {
    const trailingMask = (1 << bits) - 1;
    if ((value & trailingMask) !== 0) {
      throw new Error(
        "INVALID_TOTP_SECRET: Non-canonical Base32 secret has non-zero trailing unused bits.",
      );
    }
  }
  if (bytes.length === 0) {
    throw new Error("INVALID_TOTP_SECRET: Decoded secret is empty.");
  }
  return Buffer.from(bytes);
}

/**
 * Parses either a raw Base32 secret or an `otpauth://totp/...` provisioning URI.
 * Rejects explicitly supplied unsupported parameters with `INVALID_TOTP_PARAM`.
 */
export function parseTotpSecretOrUri(
  secretOrUri: string,
  defaults: Partial<Pick<ParsedTotpSpec, "periodSec" | "digits" | "algorithm">> = {},
): ParsedTotpSpec {
  const trimmed = typeof secretOrUri === "string" ? secretOrUri.trim() : "";
  if (!trimmed) {
    throw new Error("INVALID_TOTP_SECRET: TOTP secret cannot be empty.");
  }
  let secret = trimmed;
  let periodSec =
    defaults.periodSec !== undefined ? validateTotpPeriodSec(defaults.periodSec) : 30;
  let digits: TotpDigits =
    defaults.digits !== undefined ? validateTotpDigits(defaults.digits) : 6;
  let algorithm: TotpAlgorithm =
    defaults.algorithm !== undefined ? validateTotpAlgorithm(defaults.algorithm) : "sha1";

  if (/^otpauth:\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error("INVALID_TOTP_SECRET: Malformed otpauth:// URI.");
    }
    if (parsed.hostname.toLowerCase() !== "totp") {
      throw new Error("INVALID_TOTP_SECRET: Only otpauth://totp/ URIs are supported.");
    }
    const paramSecret = parsed.searchParams.get("secret")?.trim() ?? "";
    if (!paramSecret) {
      throw new Error("INVALID_TOTP_SECRET: otpauth:// URI is missing required secret parameter.");
    }
    secret = paramSecret;

    if (parsed.searchParams.has("period")) {
      const rawPeriod = parsed.searchParams.get("period")?.trim() ?? "";
      if (!/^\d+$/.test(rawPeriod)) {
        throw new Error(
          `INVALID_TOTP_PARAM: Unsupported TOTP period "${rawPeriod}" (must be a finite integer between 1 and 300).`,
        );
      }
      periodSec = validateTotpPeriodSec(Number(rawPeriod));
    }

    if (parsed.searchParams.has("digits")) {
      const rawDigits = parsed.searchParams.get("digits")?.trim() ?? "";
      if (!/^\d+$/.test(rawDigits)) {
        throw new Error(
          `INVALID_TOTP_PARAM: Unsupported TOTP digits "${rawDigits}" (supported: 6, 7, 8).`,
        );
      }
      digits = validateTotpDigits(Number(rawDigits));
    }

    if (parsed.searchParams.has("algorithm")) {
      const rawAlg = parsed.searchParams.get("algorithm") ?? "";
      algorithm = validateTotpAlgorithm(rawAlg);
    }
  }

  // Validate Base32 secret structure strictly up front
  decodeBase32(secret);

  return { secret, periodSec, digits, algorithm };
}

function hotp(key: Buffer, counter: number, digits: TotpDigits, algorithm: TotpAlgorithm): string {
  const counterBuf = Buffer.alloc(8);
  const bigCounter = BigInt(counter);
  counterBuf.writeBigUInt64BE(bigCounter, 0);

  const digest = crypto.createHmac(algorithm, key).update(counterBuf).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binCode =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  const mod = 10 ** digits;
  return String(binCode % mod).padStart(digits, "0");
}

/**
 * Generates an RFC 6238 TOTP code from a Base32 secret or `otpauth://totp/...` URI.
 * Never logs or exposes the underlying secret material.
 */
export function generateTotp(secretOrUri: string, opts: TotpOptions = {}): TotpResult {
  const explicitPeriod =
    opts.periodSec !== undefined ? validateTotpPeriodSec(opts.periodSec) : undefined;
  const explicitDigits =
    opts.digits !== undefined ? validateTotpDigits(opts.digits) : undefined;
  const explicitAlgorithm =
    opts.algorithm !== undefined ? validateTotpAlgorithm(opts.algorithm) : undefined;
  const nowMs = opts.nowMs !== undefined ? validateTotpNowMs(opts.nowMs) : Date.now();

  const spec = parseTotpSecretOrUri(secretOrUri, {
    periodSec: explicitPeriod,
    digits: explicitDigits,
    algorithm: explicitAlgorithm,
  });
  const periodSec = explicitPeriod ?? spec.periodSec;
  const digits: TotpDigits = explicitDigits ?? spec.digits;
  const algorithm: TotpAlgorithm = explicitAlgorithm ?? spec.algorithm;
  const key = decodeBase32(spec.secret);

  const epochSec = Math.floor(nowMs / 1000);
  const counter = Math.floor(epochSec / periodSec);
  const elapsedInWindow = ((epochSec % periodSec) + periodSec) % periodSec;
  const remainingSec = periodSec - elapsedInWindow;
  const code = hotp(key, counter, digits, algorithm);

  return { code, remainingSec, periodSec, counter, digits, algorithm };
}

/**
 * Constant-time RFC 6238 TOTP verifier supporting +/- `window` time-step drift (default 1 step, max 3).
 */
export function verifyTotp(
  secretOrUri: string,
  candidateCode: string,
  opts: TotpOptions & { window?: number } = {},
): boolean {
  const explicitPeriod =
    opts.periodSec !== undefined ? validateTotpPeriodSec(opts.periodSec) : undefined;
  const explicitDigits =
    opts.digits !== undefined ? validateTotpDigits(opts.digits) : undefined;
  const explicitAlgorithm =
    opts.algorithm !== undefined ? validateTotpAlgorithm(opts.algorithm) : undefined;
  const window = opts.window !== undefined ? validateTotpWindow(opts.window) : 1;
  const nowMs = opts.nowMs !== undefined ? validateTotpNowMs(opts.nowMs) : Date.now();

  const spec = parseTotpSecretOrUri(secretOrUri, {
    periodSec: explicitPeriod,
    digits: explicitDigits,
    algorithm: explicitAlgorithm,
  });
  const periodSec = explicitPeriod ?? spec.periodSec;
  const digits: TotpDigits = explicitDigits ?? spec.digits;
  const algorithm: TotpAlgorithm = explicitAlgorithm ?? spec.algorithm;
  const key = decodeBase32(spec.secret);

  if (typeof candidateCode !== "string") return false;
  const cleanCode = candidateCode.replace(/\s+/g, "");
  if (!/^\d{6,8}$/.test(cleanCode) || cleanCode.length !== digits) return false;

  const baseCounter = Math.floor(Math.floor(nowMs / 1000) / periodSec);
  const candBuf = Buffer.from(cleanCode, "ascii");

  for (let delta = -window; delta <= window; delta++) {
    const c = baseCounter + delta;
    if (c < 0) continue;
    const expected = Buffer.from(hotp(key, c, digits, algorithm), "ascii");
    if (expected.length === candBuf.length && crypto.timingSafeEqual(expected, candBuf)) {
      return true;
    }
  }
  return false;
}
