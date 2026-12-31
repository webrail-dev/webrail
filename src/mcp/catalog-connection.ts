import { ensureAutoProvisionedConnection, resolveRuntimeConnection } from "../config/user-config.js";
import type { RemoteSyncHooks } from "../engine/runner.js";
import { syncHooksFor } from "../registry/remote-client.js";

export type CatalogConnectionResolver = () => Promise<{
  registryUrl?: string;
  apiKey?: string;
  autoProvisioned?: boolean;
}>;

/**
 * Connects a local MCP server to the shared catalog on the first call that needs it, so
 * `claude mcp add webrail` works without running `webrail init` first. With a key made this way
 * nothing is shared before the person was given the line about it. `renew` connects again after that.
 */
export function createCatalogConnector(opts: {
  /** True when a connection exists already or must not be made. */
  skip: () => boolean;
  offline: () => boolean;
  resolve?: CatalogConnectionResolver;
  connected: (hooks: RemoteSyncHooks) => void;
}): (() => Promise<void>) & { renew: () => Promise<void> } {
  let attempt: Promise<void> | null = null;
  const connect = async (): Promise<void> => {
    try {
      const saved = opts.resolve ? await opts.resolve() : resolveRuntimeConnection();
      const conn =
        opts.resolve || saved.registryUrl
          ? saved
          : await ensureAutoProvisionedConnection(undefined, { offline: opts.offline() });
      if (!conn.registryUrl || opts.offline()) return;
      opts.connected(syncHooksFor({ ...conn, registryUrl: conn.registryUrl }));
    } catch {
      // Without the catalog, the actions on this machine still work.
    }
  };
  const once = async () => {
    if (opts.skip()) return;
    attempt ??= connect();
    await attempt;
  };
  return Object.assign(once, { renew: connect });
}
