/** What the entries of one answer of the hosted server may take, in characters as they are sent. It answers many at once. */
export const HOSTED_ANSWER = 400_000;

const sizeOf = (value: unknown): number => JSON.stringify(value)?.length ?? 0;

/**
 * Makes an answer that is too large smaller: first the longest texts, all to the same length, then what is inside of a
 * fact and too large, and last the number of entries. It says which facts were cut and how many entries are left out.
 */
export function withinHosted<T extends Record<string, unknown>>(payload: T, most = HOSTED_ANSWER): T {
  const items = payload.items;
  if (!Array.isArray(items) || sizeOf(items) <= most) return payload;
  const cut = new Set<string>();
  const fit = (cap: number) => {
    cut.clear();
    return items.map((item) => {
      if (typeof item !== "object" || item === null) return item;
      return Object.fromEntries(
        Object.entries(item).map(([name, value]) => {
          if (typeof value === "string" ? value.length <= cap && sizeOf(value) <= cap * 2 : sizeOf(value) <= cap * 2) return [name, value];
          cut.add(name);
          if (typeof value !== "string") return [name, null];
          // Some characters take six times their place when they are sent.
          const kept = value.slice(0, Math.max(0, cap - 3));
          return [name, `${kept.slice(0, Math.floor(kept.length * Math.min(1, (cap * 2) / Math.max(1, sizeOf(kept)))))}...`];
        }),
      );
    });
  };
  let cap = most / 2;
  let fitted = fit(cap);
  while (sizeOf(fitted) > most && cap > 200) fitted = fit((cap = Math.floor(cap * 0.7)));
  let count = fitted.length;
  while (count > 1 && sizeOf(fitted.slice(0, count)) > most) count = Math.max(1, Math.floor(count * 0.8));
  const whole = "Too long for the hosted server. The same action gives it whole in webrail on your own computer.";
  return { ...payload, items: fitted.slice(0, count), shortened: { facts: [...cut], ...(count < fitted.length ? { entriesLeftOut: fitted.length - count } : {}), whole } };
}
