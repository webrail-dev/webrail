import { executeHttp } from "../engine/http-client.js";
import { assertSafePublicUrl, isLocalhostAllowedByEnv } from "../engine/net-guard.js";

/**
 * What an organisation's webhook is told. `lines` are written by the server from an action name, an
 * amount and a link. Nothing an agent or a web page supplied belongs in them.
 */
export interface WebhookMessage {
  title: string;
  lines: string[];
  link?: string;
  /** Body for receivers that are neither Slack nor Discord. */
  json: Record<string, unknown>;
}

export type WebhookKind = "slack" | "discord" | "json";

/** Posts one webhook body and returns the HTTP status. Replaced in tests. */
export type WebhookTransport = (url: string, body: string) => Promise<number>;

const SLACK_HOSTS = new Set(["hooks.slack.com", "hooks.slack-gov.com"]);
const DISCORD_HOST_RE = /^(?:(?:canary|ptb)\.)?discord(?:app)?\.com$/;

export function webhookKind(url: string): WebhookKind {
  try {
    const { hostname, pathname } = new URL(url);
    if (SLACK_HOSTS.has(hostname)) return "slack";
    if (DISCORD_HOST_RE.test(hostname) && pathname.startsWith("/api/")) return "discord";
  } catch {
    // An unreadable address is refused later, when it is checked before sending.
  }
  return "json";
}

const escapeSlack = (text: string): string =>
  text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const escapeDiscord = (text: string): string => text.replace(/([\\`*_~|>[\]()#])/g, "\\$1");

/** Slack and Discord reject or ignore a body without their own text field, so each gets its own shape. */
export function buildWebhookBody(url: string, message: WebhookMessage): Record<string, unknown> {
  const kind = webhookKind(url);
  if (kind === "slack") {
    const lines = [`*${escapeSlack(message.title)}*`, ...message.lines.map(escapeSlack)];
    if (message.link) lines.push(`<${escapeSlack(message.link)}|Open webrail>`);
    return { text: lines.join("\n") };
  }
  if (kind === "discord") {
    const lines = [`**${escapeDiscord(message.title)}**`, ...message.lines.map(escapeDiscord)];
    if (message.link) lines.push(message.link);
    // An action name must never ping a channel.
    return { content: lines.join("\n").slice(0, 2000), allowed_mentions: { parse: [] } };
  }
  return message.json;
}

const sendOverHttps: WebhookTransport = async (url, body) => {
  await assertSafePublicUrl(url);
  const res = await executeHttp({
    url,
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "webrail-approval-gate/1.0" },
    body,
    impersonate: "none",
    timeoutMs: 4000,
    maxRedirects: 0,
    enforcePublicHost: !isLocalhostAllowedByEnv(),
  });
  return res.status;
};

/** Best effort: a webhook that is down must never change the outcome of the request behind it. */
export async function sendWebhook(
  url: string | undefined,
  message: WebhookMessage,
  transport: WebhookTransport = sendOverHttps,
): Promise<boolean> {
  if (!url) return false;
  try {
    const status = await transport(url, JSON.stringify(buildWebhookBody(url, message)));
    return status >= 200 && status < 300;
  } catch {
    return false;
  }
}
