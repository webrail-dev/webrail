import type { Blueprint } from "./blueprint.js";

/** What differs between two versions of an action, in the terms of the page it reads. */
export interface ActionChange {
  address?: { from: string; to: string };
  /** Where on the page or in the answer the records are found. */
  list?: { from: string; to: string };
  fields: Array<{ name: string; change: "added" | "removed" | "moved"; from?: string; to?: string }>;
}

type HttpRequest = NonNullable<Blueprint["tier1_http"]>;

function addressOf(t1: HttpRequest | undefined): string {
  if (!t1) return "";
  const query = Object.entries(t1.queryParams ?? {}).map(([k, v]) => `${k}=${v}`);
  const joined = query.length > 0 ? `${t1.urlTemplate.includes("?") ? "&" : "?"}${query.join("&")}` : "";
  return `${t1.method} ${t1.urlTemplate}${joined}`;
}

const listOf = (t1: HttpRequest | undefined): string => t1?.itemsPath ?? t1?.itemSelector ?? "";

function placeOf(rule: HttpRequest["fields"][string] | undefined): string {
  if (!rule) return "";
  const place = rule.path ?? rule.selector ?? (rule.labelMatch ? `next to "${rule.labelMatch}"` : "");
  return rule.attr ? `${place || "item"} [${rule.attr}]` : place || "item";
}

export function describeActionChange(before: Blueprint, after: Blueprint): ActionChange {
  const [a, b] = [before.tier1_http, after.tier1_http];
  const change: ActionChange = { fields: [] };
  if (addressOf(a) !== addressOf(b)) change.address = { from: addressOf(a), to: addressOf(b) };
  if (listOf(a) !== listOf(b)) change.list = { from: listOf(a), to: listOf(b) };
  for (const name of new Set([...Object.keys(a?.fields ?? {}), ...Object.keys(b?.fields ?? {})])) {
    const [from, to] = [placeOf(a?.fields[name]), placeOf(b?.fields[name])];
    if (from === to) continue;
    change.fields.push({
      name,
      change: !from ? "added" : !to ? "removed" : "moved",
      ...(from ? { from } : {}),
      ...(to ? { to } : {}),
    });
  }
  return change;
}

/** Only plain names are repeated to other people, and never those that the new version brings along. */
const PLAIN_NAME_RE = /^[\w.-]{1,40}$/;

/** One line for people, e.g. "New address; price, title are read from a new place". */
export function summarizeActionChange(change: ActionChange): string {
  const named = (kind: ActionChange["fields"][number]["change"]): string => {
    const names = change.fields.filter((f) => f.change === kind).map((f) => f.name);
    const plain = names.filter((name) => PLAIN_NAME_RE.test(name)).slice(0, 8);
    const others = names.length - plain.length;
    return [...plain, ...(others > 0 ? [`${others} ${plain.length > 0 ? "more" : "field"}${others > 1 && plain.length === 0 ? "s" : ""}`] : [])].join(", ");
  };
  const added = change.fields.filter((f) => f.change === "added").length;
  const parts = [
    change.address && "new address",
    change.list && "the list is found in a new place",
    named("moved") && `read from a new place: ${named("moved")}`,
    added > 0 && `${added} new field${added > 1 ? "s" : ""}`,
    named("removed") && `no longer available: ${named("removed")}`,
  ].filter(Boolean);
  const text = parts.join("; ") || "other request details";
  return text[0]!.toUpperCase() + text.slice(1);
}
