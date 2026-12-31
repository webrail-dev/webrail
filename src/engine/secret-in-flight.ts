/** Finds a password in what a page sends, however the page wrote it. */

const LONGEST = 200_000;

/** The text with everything undone that forms and scripts do to letters like "!" or "&". */
function plain(text: string): string {
  return text
    .slice(0, LONGEST)
    .replace(/(?:%[0-9a-f]{2})+/gi, (m) => Buffer.from(m.replace(/%/g, ""), "hex").toString("utf8"))
    .replace(/\\u([0-9a-f]{4})/gi, (_m, code: string) => String.fromCharCode(parseInt(code, 16)))
    .replace(/\\(["'\\/])/g, "$1");
}

/** A short word or number is part of many others. It counts only where it stands alone. */
function stands(secret: string, text: string): boolean {
  const word = /[\p{L}\p{N}]/u;
  for (let at = text.indexOf(secret); at >= 0; at = text.indexOf(secret, at + 1)) {
    if (!word.test(text[at - 1] ?? "") && !word.test(text[at + secret.length] ?? "")) return true;
    if (secret.length >= 12) return true;
  }
  return false;
}

/** Whether a text that leaves the page has the secret in it. */
export function carries(secret: string | undefined, text: string | null | undefined): boolean {
  if (!secret || !text) return false;
  const forms = [text, plain(text), plain(plain(text)), plain(text.replace(/\+/g, " "))];
  if (forms.some((form) => stands(secret, form))) return true;
  // Some pages pack everything they send.
  const packed = plain(text).match(/[A-Za-z0-9+/_-]{8,}/g) ?? [];
  return packed.slice(0, 200).some((part) => stands(secret, plain(Buffer.from(part, "base64").toString("utf8"))));
}

/** The values a request carries in its address. What stands in the path names a page. */
const valuesOf = (address: string): string[] => (URL.canParse(address) ? [...new URL(address).searchParams.values()] : []);

/** A form that the browser sends by itself puts each field into the address as it is. */
export const isFieldInAddress = (secret: string | undefined, address: string): boolean =>
  Boolean(secret) && valuesOf(address).includes(secret!);

/** The same while the secret is being typed. A page can send what was there one or two letters ago. */
export const isPartInAddress = (part: string, address: string): boolean => valuesOf(address).some((value) => value !== "" && part.startsWith(value));

export const carriedInAddress = (secret: string | undefined, address: string): boolean =>
  valuesOf(address).some((value) => carries(secret, value));

/** The path names a page, and a password can be the same word. So this only makes it possible. */
export const standsInPath = (secret: string | undefined, address: string): boolean =>
  URL.canParse(address) && carries(secret, new URL(address).pathname);

/** Whether a script signs in with a header, as in "Authorization: Basic ...". */
export const carriedInHeaders = (secret: string | undefined, headers: Record<string, string>): boolean =>
  Object.entries(headers).some(([name, value]) => name !== "referer" && carries(secret, value));

/** Values that nobody can read and that can be a password in another form. A time or a small number is none. */
export const unreadableValues = (secret: string | undefined, address: string): string[] =>
  valuesOf(address).filter((value) => value.length >= Math.max(8, secret?.length ?? 0) && /\D/.test(value));
