import type { SecretParts } from "../schema/blueprint.js";

const PASSWORD_INPUT_RE = /\btype\s*=\s*["']?password\b|\bautocomplete\s*=\s*["']?[^"'>]*(?:password|one-time-code)/i;

function decode(text: string): string {
  let now = text;
  for (let i = 0; i < 3 && now.includes("%"); i++) {
    try {
      now = decodeURIComponent(now);
    } catch {
      break;
    }
  }
  return now;
}

/** The ways one text can be read: as it stands, from an address or a form, from JSON, and from base64. */
function readingsOf(plain: string): string[] {
  const readings = [plain, decode(plain), decode(plain.replace(/\+/g, " "))];
  for (const reading of [...readings]) {
    if (reading.includes("\\")) {
      readings.push(
        reading
          .replace(/\\u([0-9a-f]{4})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
          .replace(/\\(.)/g, "$1"),
      );
    }
    for (const part of reading.match(/[A-Za-z0-9+/_-]{6,}={0,2}/g) ?? []) readings.push(Buffer.from(part, "base64").toString("utf-8"));
  }
  return [...new Set(readings)];
}

/** Whether `word` stands in `text`. A short one has to stand alone, since its letters are also part of other words. */
function stands(text: string, word: string): boolean {
  for (let at = text.indexOf(word); at >= 0; at = text.indexOf(word, at + 1)) {
    if (word.length >= 8) return true;
    if (!/[\p{L}\p{N}]/u.test(`${text[at - 1] ?? ""}${text[at + word.length] ?? ""}`)) return true;
  }
  return false;
}

/**
 * What went into the password fields of a recording, and what those fields are called. It is kept in memory only:
 * a saved action asks for such a value anew, and an action that still holds one is not saved.
 */
export class TypedSecrets implements SecretParts {
  /** Each value, and whether the page showed the same word before it was typed, as with "admin" or "demo". */
  private readonly values = new Map<string, boolean>();
  private readonly fields = new Set<string>();

  get size(): number {
    return this.values.size;
  }

  add(value: string, shownBefore: string): void {
    const word = value.trim();
    if (!word || this.values.has(word)) return;
    this.values.set(word, stands(shownBefore, word));
  }

  addField(...names: string[]): void {
    for (const name of names) if (name.trim()) this.fields.add(name.trim());
  }

  /** The names of the password fields in the source of a page. */
  addFieldsOf(html: string): void {
    for (const [tag] of html.matchAll(/<input\b[^>]{0,2000}>/gi)) {
      if (!PASSWORD_INPUT_RE.test(tag)) continue;
      for (const [, , name] of tag.matchAll(/\s(?:name|id)\s*=\s*(["']?)([^"'\s>]{1,200})\1/gi)) this.addField(name!);
    }
  }

  fieldNames(): string[] {
    return [...this.fields];
  }

  has(value: string): boolean {
    return this.values.has(value.trim());
  }

  isSecret(name: string, value: string): boolean {
    return this.has(value) || (value !== "" && this.fields.has(name));
  }

  /** A part of an address can be the same word by chance, such as "admin" in /admin/login. */
  isSecretPath(part: string): boolean {
    return this.values.get(part.trim()) === false;
  }

  /**
   * Whether a secret stands anywhere in `node`, also inside another value or encoded. A word that the page itself
   * shows says nothing, and neither does one of three letters, unless `alsoOwnWords` is asked for.
   */
  isIn(node: unknown, alsoOwnWords = false): boolean {
    const words = [...this.values]
      .filter(([word, shown]) => alsoOwnWords || (!shown && word.length >= 4))
      .map(([word]) => word);
    if (words.length === 0) return false;
    const walk = (part: unknown): boolean => {
      if (typeof part === "string" || typeof part === "number") {
        const text = String(part);
        const readings = readingsOf(text.replace(/\{\{\w+\}\}/g, "\n"));
        return words.some((word) => (word.includes("{{") ? readingsOf(text) : readings).some((reading) => stands(reading, word)));
      }
      if (!part || typeof part !== "object") return false;
      return Array.isArray(part) ? part.some(walk) : Object.entries(part).some(([name, value]) => walk(name) || walk(value));
    };
    return walk(node);
  }

  /** An address for a log. */
  withoutSecrets(address: string): string {
    if (!URL.canParse(address)) return this.isIn(address) ? "" : address;
    const url = new URL(address);
    const secret = [...url.searchParams].filter(([name, value]) => this.isSecret(name, value));
    for (const [name] of secret) url.searchParams.set(name, "redacted");
    if (this.isIn(url.href)) return `${url.origin}/`;
    return secret.length > 0 ? url.href : address;
  }
}
