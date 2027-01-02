import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

/** What `wrap` tells the hook inside the process of the script. */
export interface HookPlan {
  script: string;
  report: string;
  /** A page of the site in which the person is signed in. Without it the script opens the browser that it asks for. */
  site?: string;
  /** Nothing that could change something leaves. The run ends at the first such request, and at the first connection that is no HTTP. */
  hold: boolean;
  /** Where to write down what was read. Without it nobody listens. */
  heard?: string;
  /** Other sites that the script names and where the person is signed in as well. */
  also?: string[];
  /** How long to wait for that browser. */
  waitsMs: number;
  /** What to say when somebody else has the browser in which the person is signed in. */
  inUse?: string;
  /** For a script in Python: the command that lends it the browser of the person. */
  lend?: string[];
  /** What `PYTHONPATH` was before `wrap` has put its own file there. */
  path?: string | null;
}

/** What a run has read, and what it typed. It lies beside the report until the run is over and never leaves this computer. */
export interface HeardThere {
  /** Without a body when only the address is known. */
  read: { url: string; body: string }[];
  typed: string[];
}

/** What the hook has seen. */
export interface HookReport {
  launched: boolean;
  signedIn: boolean;
  sent: string[];
  /** The request at which a run that may send nothing has ended. */
  held: string | null;
  /** What it would have said there, and what the pages had given the script until then. */
  says?: string;
  read?: string[];
  error?: string;
  /** Why the browser of the person could not be opened, when there was one. */
  notSignedIn?: string;
  /** The process of the script, when another program has started it. */
  pid?: number;
  /** Not everything could be seen of the script, so nobody knows what it has sent. */
  isUnseen?: true;
  page?: { url: string; title: string; shows: string };
  /** The words with which the script has found its way: addresses, names and places on the page. Never what it has typed. */
  places?: string[];
}

/** The Playwright that the script itself would load, whatever its version. */
export async function loadPlaywrightOf(script: string): Promise<typeof import("playwright") | null> {
  const from = createRequire(pathToFileURL(path.resolve(script)));
  for (const name of ["playwright", "@playwright/test", "playwright-core"]) {
    try {
      const m = from(name) as typeof import("playwright");
      if (m.chromium) return m;
    } catch {
      // Not this one.
    }
  }
  return null;
}
