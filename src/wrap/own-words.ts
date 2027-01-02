/**
 * A script that somebody has written can hold anything: passwords, keys, the address of a database. Whoever corrects it for
 * the page needs none of that. So a text that stands in the script is shown only when it is no secret to begin with: the
 * script has found its way on the page with it, or it stands in what is shown anyway (the page, the arguments, the result).
 * All others, and what somebody has noted beside the code, stay here and come back into the corrected script.
 */
export interface Hidden {
  text: string;
  /** The same for a text about the script, such as an error that repeats what was typed. */
  hide: (about: string) => string;
  /** What a script was about to send: the names of the fields, and of their values those that are shown anyway. */
  hideSent: (sent: string) => string;
  /** What was hidden and reads like the name of somebody or something: two words and more. */
  names: string[];
  /** Puts the texts back. Null when somebody has moved, added or lost one: then it could end up anywhere. */
  restore: (corrected: string) => string | null;
}

export interface Piece {
  from: number;
  to: number;
  isNote: boolean;
  isSecret?: boolean;
}

/** How a text reads in an address, in a form and in JSON. The longest first, so that no half of one is left. */
export const spellings = (word: string): string[] => {
  const inAddress = ((): string => { try { return encodeURIComponent(word); } catch { return word; } })();
  return [...new Set([word, inAddress, inAddress.replace(/%20/g, "+"), JSON.stringify(word).slice(1, -1)])].sort((a, b) => b.length - a.length);
};

const PLACE = /hidden_(\d+)_/g;
/** Shorter than this nothing is a secret, and it would be found in the middle of other words. */
const SHORTEST = 3;

/** `everything`: also what is hidden from nobody otherwise, such as short numbers, patterns and the names of other files. */
export async function piecesOfJs(source: string, name: string, everything = false): Promise<Piece[]> {
  const ts = (await import("typescript")).default;
  const file = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true, /\.[cm]?tsx?$/.test(name) ? ts.ScriptKind.TSX : ts.ScriptKind.JSX);
  const pieces: Piece[] = [];
  const notes = new Map<number, Piece>();
  const visit = (node: import("typescript").Node): void => {
    for (const r of [...(ts.getLeadingCommentRanges(source, node.getFullStart()) ?? []), ...(ts.getTrailingCommentRanges(source, node.getEnd()) ?? [])]) notes.set(r.pos, { from: r.pos + 2, to: r.kind === ts.SyntaxKind.MultiLineCommentTrivia ? r.end - 2 : r.end, isNote: true });
    const isImported = node.parent && (ts.isImportDeclaration(node.parent) || ts.isExportDeclaration(node.parent));
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) { if (!isImported || everything || /^[./]/.test(node.text)) pieces.push({ from: node.getStart() + 1, to: node.getEnd() - 1, isNote: false }); }
    else if (ts.isTemplateHead(node) || node.kind === ts.SyntaxKind.TemplateMiddle) pieces.push({ from: node.getStart() + 1, to: node.getEnd() - 2, isNote: false });
    else if (ts.isTemplateTail(node)) pieces.push({ from: node.getStart() + 1, to: node.getEnd() - 1, isNote: false });
    else if (ts.isNumericLiteral(node) || ts.isBigIntLiteral(node)) { if (everything || node.getEnd() - node.getStart() > SHORTEST) pieces.push({ from: node.getStart(), to: node.getEnd(), isNote: false }); }
    else if (everything && ts.isRegularExpressionLiteral(node)) pieces.push({ from: node.getStart(), to: node.getEnd(), isNote: false });
    else if (ts.isJsxText(node)) pieces.push({ from: node.getStart(), to: node.getEnd(), isNote: false });
    // Also a comma and a brace: behind them stands a note as often as behind a line.
    node.getChildren(file).forEach(visit);
  };
  visit(file);
  for (const token of [file.endOfFileToken]) visit(token);
  const first = everything ? /^#![^\n]*/.exec(source) : null;
  return [...pieces, ...notes.values(), ...(first ? [{ from: 2, to: first[0].length, isNote: true }] : [])];
}

/** Where the braces end that begin there. Since Python 3.12 the same quotes may stand between them. */
function endOfBraces(source: string, from: number): number {
  let depth = 0;
  for (let i = from; i < source.length; i++) {
    const c = source[i]!;
    if (c === "{" || c === "[" || c === "(") depth++;
    else if (c === "}" || c === "]" || c === ")") { if (--depth === 0) return i + 1; }
    else if (c === '"' || c === "'") {
      const quote = source.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
      let at = i + quote.length;
      while (at < source.length && !source.startsWith(quote, at)) at += source[at] === "\\" ? 2 : 1;
      i = at + quote.length - 1;
    }
  }
  return source.length;
}

/** Python has strings, notes and numbers, and nothing else in which a quote could stand. */
export function piecesOfPython(source: string, everything = false): Piece[] {
  const pieces: Piece[] = [];
  const token = everything ? /#[^\n]*|(?<![\w.])\.?\d[\w.]*|((?<![A-Za-z0-9_])[rRbBuUfFtT]{1,3}(?=["'])|)("""|'''|"|')/g : /#[^\n]*|(?<![\w.])\.?\d[\w.]{3,}|((?<![A-Za-z0-9_])[rRbBuUfFtT]{1,3}(?=["'])|)("""|'''|"|')/g;
  for (let m = token.exec(source); m; m = token.exec(source)) {
    if (m[0].startsWith("#")) {
      pieces.push({ from: m.index + 1, to: m.index + m[0].length, isNote: true });
      continue;
    }
    if (!m[2]) {
      pieces.push({ from: m.index, to: m.index + m[0].length, isNote: false });
      continue;
    }
    const quote = m[2];
    const from = m.index + m[0].length;
    let at = from;
    const isMixed = /f|t/i.test(m[1]!);
    while (at < source.length && !source.startsWith(quote, at) && !(quote.length === 1 && source[at] === "\n")) at = isMixed && source[at] === "{" ? (source[at + 1] === "{" ? at + 2 : endOfBraces(source, at)) : at + (source[at] === "\\" ? 2 : 1);
    const end = Math.min(at, source.length);
    if (isMixed && !everything) {
      // What stands between braces is code. It can hold texts of its own, so where nothing may be missed it goes as a whole.
      let begin = from;
      for (let i = from, depth = 0; i <= end; i++) {
        if (i === end) { if (depth === 0) pieces.push({ from: begin, to: end, isNote: false }); }
        else if (source[i] === "{" && source[i + 1] === "{" && depth === 0) i++;
        else if (source[i] === "{" && depth === 0) {
          pieces.push({ from: begin, to: i, isNote: false });
          const over = Math.min(endOfBraces(source, i), end);
          // The texts in there are texts as well.
          pieces.push(...piecesOfPython(source.slice(i + 1, over)).map((p) => ({ ...p, from: p.from + i + 1, to: p.to + i + 1 })));
          begin = over;
          i = over - 1;
        }
      }
    } else pieces.push({ from, to: end, isNote: false });
    token.lastIndex = end + quote.length;
  }
  return pieces;
}

/** The same word in an address, in a form of an old page and in JSON. */
export function readings(word: string): string[] {
  const plain = word.replace(/\+/g, " ");
  const all = [word, plain];
  for (const w of [word, plain]) {
    try { all.push(decodeURIComponent(w)); } catch { /* It is written for another alphabet. */ }
    try { all.push(String(JSON.parse(`"${w}"`))); } catch { /* It is no JSON. */ }
  }
  return all;
}
/** How a password is written on its way depends on the page, so nobody could look for it. What is not known to be open stays here. */
function openOnly(sent: string, isShown: (words: string) => boolean): string {
  // A form in parts says where a value begins and ends, and the value can hold any sign.
  if (/Content-Disposition: form-data/i.test(sent)) return sent.replace(/(Content-Disposition: form-data[^\r\n]*(?:\r?\n[^\r\n]+)*\r?\n\r?\n)([\s\S]*?)(?=\r?\n--|$)/gi, (_all, head: string, value: string) => head + (value.length < SHORTEST || isShown(value) ? value : "(kept here)"));
  return sent.replace(/("(?:[^"\\]|\\.)*"|[^\s&=?{}[\],:;"<>]+)(\s*[=:])?/g, (all, word: string, sign: string | undefined, at: number) => {
    const bare = word.replace(/^"|"$/g, "");
    // Behind a sign stands a value, also when it ends with one.
    const isName = sign !== undefined && sent[at - 1] !== "=";
    return isName || bare.length < SHORTEST || readings(bare).some(isShown) ? all : word.startsWith('"') ? '"(kept here)"' : "(kept here)";
  });
}

const LOOKS_LIKE_CODE = /\b(?:document\s*\.|querySelector(?:All)?\s*\(|(?:innerText|textContent)\b|getAttribute\s*\()/;
/** Code that the script runs in the page stands in it as a text. It reads without a fault as code and calls something, which no sentence and no address does. */
async function isPageCode(text: string): Promise<boolean> {
  if (!LOOKS_LIKE_CODE.test(text)) return false;
  const ts = (await import("typescript")).default;
  const source = `(${text.trim().replace(/;$/, "")}\n)`;
  const isWhole = [source, text].some((one) => (ts.transpileModule(one, { reportDiagnostics: true, compilerOptions: { target: ts.ScriptTarget.ESNext, allowJs: true } }).diagnostics ?? []).length === 0);
  if (!isWhole) return false;
  let calls = false;
  const visit = (node: import("typescript").Node): void => {
    if (ts.isCallExpression(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node)) calls = true;
    else ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile("page.js", source, ts.ScriptTarget.Latest, true));
  return calls;
}
/** An address with settings behind its question mark. What the settings are called is the site's own, and what stands in them may not be. */
const WITH_SETTINGS = /^(?:[a-z][\w+.-]*:\/\/[^\s?]*|\/[^\s?]*|[\w.%-]+(?:\/[\w.%-]*)+|[\w-]+\.[a-z]{2,5})?\?(?=[\w.[\]%-]+=)[^\s]*$/i;
function valuesInAddress(p: Piece, text: string): Piece[] {
  const at = text.indexOf("?");
  const rest = text.slice(at + 1);
  const anchor = rest.indexOf("#");
  // What stands there without a name is a value as well.
  const values = [...(anchor >= 0 ? rest.slice(0, anchor) : rest).matchAll(/[^&]+/g)].map((m) => {
    const start = p.from + at + 1 + m.index;
    return { from: start + m[0].indexOf("=") + 1, to: start + m[0].length, isNote: false };
  });
  return [{ ...p, to: p.from + at }, ...values, ...(anchor >= 0 ? [{ from: p.from + at + 1 + anchor + 1, to: p.to, isNote: false }] : [])].filter((one) => one.to > one.from);
}
/** Every text of a script, also those inside of code that is a text itself. Quick, and only to ask the page which of them are about it. */
export const textsIn = (source: string): string[] =>
  [...source.matchAll(/("""|'''|["'`])((?:\\.|(?!\1)[^\\]){1,4000}?)\1/g)].flatMap(([, , text]) => (/["'`]/.test(text!) ? [text!, ...textsIn(text!)] : [text!]));
/** Whether these words stand there by themselves. A number of four digits stands in many longer ones, and that says nothing. */
export function standsIn(shown: string, words: string): boolean {
  const isLetter = (c: string | undefined): boolean => c !== undefined && /[\p{L}\p{N}]/u.test(c);
  for (let at = shown.indexOf(words); at >= 0; at = shown.indexOf(words, at + 1)) {
    const [before, after] = [[...shown.slice(Math.max(0, at - 2), at)].at(-1), [...shown.slice(at + words.length, at + words.length + 2)][0]];
    if (!(isLetter(before) && isLetter([...words][0])) && !(isLetter(after) && isLetter([...words].at(-1)))) return true;
  }
  return false;
}

/**
 * `places`: what the script has told Playwright about where things are. `seen`: what whoever corrects it gets to see anyway.
 * `secrets`: where passwords and sign-ins stand in it that are kept on this computer. They are open nowhere, also not in a place.
 */
export async function hideOwnWords(source: string, name: string, places: readonly string[], seen: readonly string[] = [], secrets: readonly { from: number; to: number }[] = []): Promise<Hidden> {
  const pieces = /\.pyw?$/i.test(name) ? piecesOfPython(source) : await piecesOfJs(source, name);
  for (const [n, p] of [...pieces.entries()].reverse()) {
    const text = source.slice(p.from, p.to);
    if (!p.isNote && WITH_SETTINGS.test(text)) pieces.splice(n, 1, ...valuesInAddress(p, text));
    // Of code for the page only its own texts and notes are somebody's words.
    else if (!p.isNote && (await isPageCode(text))) pieces.splice(n, 1, ...(await piecesOfJs(text, "page.js")).map((one) => ({ ...one, from: one.from + p.from, to: one.to + p.from })));
  }
  const all = [...pieces, ...secrets.map((s) => ({ ...s, isNote: false, isSecret: true }))].sort((a, b) => a.from - b.from || b.to - a.to);
  const kept: string[] = [];
  const numbers = new Map<string, number>();
  const ofPlaces = places.join("\n");
  const ofPage = seen.join("\n");
  const isShown = (words: string): boolean => ofPlaces.includes(words) || standsIn(ofPage, words);
  let text = "";
  let done = 0;
  for (const { from, to, isNote, isSecret } of all) {
    const words = source.slice(from, to);
    // A script may hold such a word itself, and then it would come back as another.
    const isOpen = !isNote && !isSecret && !PLACE.test(words) && (words.trim().length < SHORTEST || isShown(words.trim()) || isShown(words.trim().replace(/\\(["'`\\])/g, "$1")));
    PLACE.lastIndex = 0;
    if (from < done || isOpen || (isNote && words.trim() === "") || (from < 2 && source.startsWith("#!"))) continue;
    if (!numbers.has(words)) numbers.set(words, kept.push(words) - 1);
    text += `${source.slice(done, from)}hidden_${numbers.get(words)}_`;
    done = to;
  }
  text += source.slice(done);
  const order = (s: string): string => [...s.matchAll(PLACE)].map((m) => m[1]).join(",");
  const values = [...numbers.keys()].filter((w) => w.trim().length > SHORTEST && !/\n/.test(w)).sort((a, b) => b.length - a.length);
  return {
    text,
    names: kept.filter((w) => w.length <= 200 && (w.match(/[\p{L}\p{N}]{2,}/gu) ?? []).length >= 2 && !/[/\\<>{}[\]=]/.test(w)),
    hide: (about) => values.reduce((s, w) => spellings(w).reduce((t, one) => t.replaceAll(one, `hidden_${numbers.get(w)}_`), s), about),
    hideSent: (sent) => openOnly(sent, isShown),
    restore: (corrected) => (order(corrected) === order(text) ? corrected.replace(PLACE, (_m, n: string) => kept[Number(n)]!) : null),
  };
}
