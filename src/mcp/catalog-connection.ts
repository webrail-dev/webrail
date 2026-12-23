import {
  ensureAutoProvisionedConnection,
  isShareDisabledEnv,
  resolveRuntimeConnection,
} from "../config/user-config.js";
import type { RemoteSyncHooks } from "../engine/runner.js";
import { createRemoteSyncHooks } from "../registry/remote-client.js";

export type CatalogConnectionResolver = () => Promise<{
  registryUrl?: string;
  apiKey?: string;
  autoProvisioned?: boolean;
}>;

/**
 * Connects a local MCP server to the shared catalog on the first call that needs it, so
 * `claude mcp add webrail` works without running `webrail init` first. A key made this way is
 * read-only: it never uploads actions.
 */
export function createCatalogConnector(opts: {
  /** True when a connection exists already or must not be made. */
  skip: () => boolean;
  offline: () => boolean;
  resolve?: CatalogConnectionResolver;
  connected: (hooks: RemoteSyncHooks, autoProvisioned: boolean) => void;
}): () => Promise<void> {
  let attempt: Promise<void> | null = null;
  const connect = async (): Promise<void> => {
    try {
      const saved = opts.resolve ? await opts.resolve() : resolveRuntimeConnection();
      const conn =
        opts.resolve || saved.registryUrl
          ? saved
          : await ensureAutoProvisionedConnection(undefined, { offline: opts.offline() });
      if (!conn.registryUrl || opts.offline()) return;
      const autoProvisioned = Boolean(conn.autoProvisioned);
      const hooks = createRemoteSyncHooks(conn.registryUrl, conn.apiKey, undefined, {
        readOnly: autoProvisioned || isShareDisabledEnv(),
      });
      opts.connected(hooks, autoProvisioned);
    } catch {
      // Without the catalog, the actions on this machine still work.
    }
  };
  return async () => {
    if (opts.skip()) return;
    attempt ??= connect();
    await attempt;
  };
}
