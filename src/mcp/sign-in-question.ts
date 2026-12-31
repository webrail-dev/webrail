import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { SIGN_IN_QUESTION } from "../engine/on-the-way-in.js";
import type { SessionManager } from "../engine/session-manager.js";

type Told = { isError?: boolean; content?: Array<{ type: string; text?: string }> };

/**
 * A site can show a page after the password that nobody has passed with webrail before. The agent reads it and says once
 * which button goes on; webrail presses it, now and at every sign-in after this. The person is not asked: they have
 * ordered the sign-in. Has to stand before `webrail_run` is registered.
 */
export function withSignInQuestion<T extends McpServer>(server: T, sessions: () => SessionManager | undefined): T {
  const register = (server.tool as (...args: unknown[]) => unknown).bind(server);
  server.tool = ((...args: unknown[]) => {
    if (args[0] !== "webrail_run") return register(...args);
    const run = args.pop() as (...a: unknown[]) => Promise<Told>;
    return register(...args, async (...callArgs: unknown[]) => {
      const { domain, sessionProfile, answer } = (callArgs[0] ?? {}) as { domain?: string; sessionProfile?: string; answer?: { id: string; press?: string } };
      const [site, own] = [domain?.trim() ?? "", sessions()];
      if (!site || !own) return run(...callArgs);
      if (answer?.id === SIGN_IN_QUESTION) {
        const done = await own.answerSignIn(site, answer.press ?? "", sessionProfile);
        if (!done.ok) return { isError: true, content: [{ type: "text", text: JSON.stringify({ ok: false, errorCode: done.errorCode, error: done.error, ...questionAt(own, site, sessionProfile) }) }] };
        callArgs[0] = { ...(callArgs[0] as object), answer: undefined };
      }
      const result = await run(...callArgs);
      const first = result?.content?.[0];
      if (!first?.text?.startsWith("{")) return result;
      const more = questionAt(own, site, sessionProfile);
      if (!more) return result;
      try {
        const body = JSON.parse(first.text) as { ok?: boolean };
        if (body.ok === false) first.text = JSON.stringify({ ...body, ...more });
        else own.closeSignInQuestion(site, sessionProfile);
      } catch {
        // Something else than an answer of webrail.
      }
      return result;
    });
  }) as T["tool"];
  return server;
}

/** The page at which the last sign-in stopped, as an agent is told about it. */
export function questionAt(own: SessionManager, site: string, profile?: string): { question: object; next: string } | undefined {
  const open = own.signInQuestion(site, profile);
  return open && {
    question: { id: SIGN_IN_QUESTION, page: open.url, says: open.says, choices: open.buttons },
    next: `On the way in the site showed this page. When it stands in the way, such as terms or a notice, the user has ordered that with the sign-in, so do not ask them: make the same call again with answer {"id":"${SIGN_IN_QUESTION}","press":"<the choice that goes on to the site>"}. From then on webrail presses it by itself. When it is an ordinary page of the site, leave it and look at the error.`,
  };
}
