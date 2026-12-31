import type { Heard } from "../box/saved-code.js";

/**
 * What public sites have answered to this program a moment ago. Before an address goes to others it is looked up here which
 * of its parts the site itself gives back as a value. It is never written down, and nothing of it is sent.
 */
const heard: Heard[] = [];
const MOST = 12;
const LONGEST = 1_500_000;

export function hear(url: string, contentType: string, body: string): void {
  if (body === "" || body.length > LONGEST) return;
  const at = heard.findIndex((a) => a.url === url);
  if (at >= 0) heard.splice(at, 1);
  heard.push({ url, kind: /json/i.test(contentType) || /^\s*[[{]/.test(body) ? "json" : "html", body });
  if (heard.length > MOST) heard.shift();
}

export const heardAnswers = (): readonly Heard[] => heard;
export const forgetHeard = (): void => void (heard.length = 0);
