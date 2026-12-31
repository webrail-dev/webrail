import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { isAnythingHeld, rememberTold, SHARE_NOTICE, sharingFor, startHolding, takeHeld } from "../config/sharing.js";
import { resolveRuntimeConnection } from "../config/user-config.js";
import type { RemoteSyncHooks } from "../engine/runner.js";
import { isPublicAddress } from "../registry/address-scope.js";
import { contributePublicAction, prepareShare } from "../registry/remote-client.js";
import type { Blueprint } from "../schema/blueprint.js";

/** Only what could really go out, so that nobody gets a key or a notice for something that stays here anyway. */
async function shareable(actions: Blueprint[]): Promise<Blueprint[]> {
  const isOne = await Promise.all(
    actions.map(async (bp) => !bp.sessionRequired && (await isPublicAddress(bp.domain).catch(() => false)) && prepareShare(bp).ok),
  );
  return actions.filter((_bp, i) => isOne[i]);
}

/**
 * A program that an agent starts has no screen of its own, and what it prints ends up in a log. So the one line about
 * sharing comes with the first answer that follows the connection to the catalog. What was saved until then is held,
 * and goes out after that answer.
 */
export function withShareNotice<T extends McpServer>(
  server: T,
  /** Connects again with what holds now. */
  { renew }: { renew: () => Promise<RemoteSyncHooks | undefined> },
): T {
  startHolding();
  const register = (server.tool as (...args: unknown[]) => unknown).bind(server);
  let isBusy = false;
  let isSettled = false;

  const settle = async (): Promise<string | undefined> => {
    const actions = await shareable(takeHeld());
    // Most installs never ask the catalog for anything before they have saved something themselves.
    if (actions.length > 0 && !resolveRuntimeConnection().registryUrl) await renew();
    const conn = resolveRuntimeConnection();
    const { hasToTell } = sharingFor(conn);
    isSettled = Boolean(conn.registryUrl) && !hasToTell;
    if (hasToTell) rememberTold(conn);
    if (!sharingFor(conn).everybody || (!hasToTell && actions.length === 0)) return undefined;
    const hooks = await renew();
    // After the answer, so that nothing leaves before the line does, and nobody waits for it.
    setTimeout(() => {
      for (const bp of actions) void contributePublicAction(bp, hooks, { verifiedDirect: true, optedOut: false });
    }, 0);
    return hasToTell ? SHARE_NOTICE : undefined;
  };

  server.tool = ((...args: unknown[]) => {
    const handler = args.pop() as (...a: unknown[]) => Promise<{ content?: Array<{ type: string; text?: string }> }>;
    return register(...args, async (...callArgs: unknown[]) => {
      const answer = await handler(...callArgs);
      if (isBusy || (isSettled && !isAnythingHeld()) || !Array.isArray(answer?.content)) return answer;
      isBusy = true;
      try {
        const notice = await settle();
        if (notice) answer.content.push({ type: "text", text: notice });
      } catch {
        // Sharing must never cost the person their answer.
      } finally {
        isBusy = false;
      }
      return answer;
    });
  }) as T["tool"];
  return server;
}
