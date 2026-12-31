import { parseArgs, type ParseArgsConfig } from "node:util";
import { WEBRAIL } from "../config/own-command.js";
import { isOfflineEnv, normalizeRegistryOrigin, resolveRuntimeConnection } from "../config/user-config.js";

/** An error with a stable code for `--json` and a next step for people. */
export class CliError extends Error {
  constructor(
    message: string,
    readonly code: string,
    readonly hint?: string,
  ) {
    super(message);
  }
}

export interface AccountConnection {
  /** Origin of the server the account lives on. */
  registry: string;
  request(method: string, route: string, body?: unknown): Promise<Record<string, any>>;
}

/** The connected account, or an error that says how to connect one. */
export function connectAccount(): AccountConnection {
  const { registryUrl, apiKey, autoProvisioned } = resolveRuntimeConnection();
  if (isOfflineEnv()) {
    throw new CliError("Offline mode is on, and this command needs your account's server.", "OFFLINE_BLOCKED");
  }
  if (!registryUrl || !apiKey || autoProvisioned) {
    throw new CliError(
      "No account is connected on this machine.",
      "AUTH_NOT_CONFIGURED",
      `Run \`${WEBRAIL} init --key <apiKey>\` with a key from your organisation, or \`${WEBRAIL} init\` for a new account.`,
    );
  }
  const base = registryUrl.replace(/\/+$/, "");
  return {
    registry: normalizeRegistryOrigin(registryUrl)!,
    request: async (method, route, body) => {
      const res = await fetch(base + route, {
        method,
        headers: {
          "x-webrail-key": apiKey,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      }).catch((err: unknown) => {
        const cause = err instanceof Error ? ((err.cause as Error | undefined)?.message ?? err.message) : String(err);
        throw new CliError(`Could not reach ${base}: ${cause}`, "SERVER_UNREACHABLE");
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, any>;
      if (!res.ok) {
        throw new CliError(
          typeof data.error === "string" ? data.error : `The server answered HTTP ${res.status}.`,
          typeof data.code === "string" ? data.code : `HTTP_${res.status}`,
        );
      }
      return data;
    },
  };
}

export interface CommandInput {
  positionals: string[];
  flags: Record<string, string | boolean | undefined>;
  json: boolean;
}

/**
 * Runs one account command: `--help`, `--json`, unknown options and errors behave the same in all of
 * them. The handler returns what `--json` prints, and prints its own text otherwise.
 */
export async function runAccountCommand(
  args: string[],
  help: string,
  options: NonNullable<ParseArgsConfig["options"]>,
  handler: (input: CommandInput) => Promise<object>,
): Promise<void> {
  if (args.includes("--help") || args.includes("-h")) {
    console.log(help);
    return;
  }
  const json = args.includes("--json") || args.includes("--pretty");
  try {
    let parsed: ReturnType<typeof parseArgs>;
    try {
      parsed = parseArgs({
        args,
        allowPositionals: true,
        options: { ...options, json: { type: "boolean" }, pretty: { type: "boolean" } },
      });
    } catch (err) {
      const message = err instanceof Error ? err.message.split(". ")[0]! : String(err);
      throw new CliError(message, "INVALID_ARGS", "Add --help to see what this command accepts.");
    }
    const result = await handler({
      positionals: parsed.positionals,
      flags: parsed.values as CommandInput["flags"],
      json,
    });
    if (json) console.log(JSON.stringify({ ok: true, ...result }, null, 2));
  } catch (err) {
    const { message } = err as Error;
    const { code, hint } = err instanceof CliError ? err : { code: "FAILED", hint: undefined };
    if (json) {
      console.log(JSON.stringify({ ok: false, errorCode: code, error: message, ...(hint ? { hint } : {}) }, null, 2));
    } else {
      console.error(`Error: ${message}${hint ? `\n${hint}` : ""}`);
    }
    process.exitCode = 1;
  }
}

export function formatWhen(iso: string | undefined): string {
  if (!iso) return "unknown time";
  const minutes = Math.round((Date.now() - Date.parse(iso)) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 48 * 60) return `${Math.round(minutes / 60)} h ago`;
  return `on ${iso.slice(0, 10)}`;
}
