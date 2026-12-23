import { createInterface } from "node:readline/promises";
import { plainText } from "../engine/plain-text.js";
import { APPROVALS_HELP } from "./help.js";
import { CliError, connectAccount, formatWhen, runAccountCommand, type AccountConnection } from "./account-client.js";

interface Approval {
  id: string;
  blueprintId: string;
  estimatedUsd: number;
  summary: string;
  params: Record<string, unknown>;
  status: "awaiting_approval" | "approved" | "rejected";
  requestedBy?: string;
  decidedBy?: string;
  createdAt: string;
  decidedAt?: string;
  consumedAt?: string;
}

const STATUS_TEXT: Record<Approval["status"], string> = {
  awaiting_approval: "waiting",
  approved: "approved",
  rejected: "denied",
};

function describe(raw: Approval): string {
  const a: Approval = {
    ...raw,
    blueprintId: plainText(raw.blueprintId),
    summary: plainText(raw.summary),
    ...(raw.requestedBy ? { requestedBy: plainText(raw.requestedBy) } : {}),
    ...(raw.decidedBy ? { decidedBy: plainText(raw.decidedBy) } : {}),
  };
  const params = Object.entries(a.params).map(([k, v]) => {
    const value = plainText(String(v));
    return `    ${plainText(k)} = ${value.length > 200 ? `${value.slice(0, 200)}… (${value.length} characters)` : value}`;
  });
  const decided = a.decidedAt
    ? `, ${STATUS_TEXT[a.status]} ${formatWhen(a.decidedAt)}${a.decidedBy ? ` by ${a.decidedBy}` : ""}${a.consumedAt ? ", used" : ""}`
    : "";
  return [
    `${a.id}  ${a.blueprintId}`,
    `  ${a.summary}`,
    ...(params.length > 0 ? ["  With:", ...params] : []),
    `  Asked ${formatWhen(a.createdAt)}${a.requestedBy ? ` by ${a.requestedBy}` : ""}${decided}`,
  ].join("\n");
}

const fetchApprovals = async (account: AccountConnection): Promise<Approval[]> =>
  (await account.request("GET", "/v1/approvals")).approvals as Approval[];

async function confirmApproval(account: AccountConnection, id: string): Promise<void> {
  const approval = (await fetchApprovals(account)).find((a) => a.id === id);
  if (!approval) throw new CliError(`No request ${id} was found.`, "NOT_FOUND");
  if (!process.stdin.isTTY) {
    throw new CliError(
      `Approving needs a person to confirm:\n${describe(approval)}`,
      "CONFIRMATION_REQUIRED",
      "Run this in a terminal, or add --yes.",
    );
  }
  console.log(describe(approval));
  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  const answer = await prompt.question("Allow this write? [y/N] ").finally(() => prompt.close());
  if (!/^y(?:es)?$/i.test(answer.trim())) throw new CliError("Not approved.", "CANCELLED");
}

export async function runApprovalsCommand(args: string[]): Promise<void> {
  await runAccountCommand(
    args,
    APPROVALS_HELP,
    { all: { type: "boolean" }, yes: { type: "boolean", short: "y" } },
    async ({ positionals, flags, json }) => {
      const [action = "list", id, extra] = positionals;
      if (extra !== undefined) throw new CliError(`Unexpected argument "${extra}".`, "INVALID_ARGS");

      if (action === "list") {
        const all = await fetchApprovals(connectAccount());
        const approvals = flags.all ? all : all.filter((a) => a.status === "awaiting_approval");
        if (!json) {
          console.log(
            approvals.length > 0
              ? approvals.map(describe).join("\n\n")
              : flags.all
                ? "No approval requests yet."
                : "Nothing waits for your approval.",
          );
        }
        return { approvals };
      }

      const route = { approve: "approve", deny: "reject", reject: "reject" }[action];
      if (!route) {
        throw new CliError(`Unknown command "approvals ${action}".`, "INVALID_ARGS", "Use list, approve <id> or deny <id>.");
      }
      if (!id || !/^[\w-]+$/.test(id)) {
        throw new CliError(`Pass the ID of the request: webrail approvals ${action} <id>`, "INVALID_ARGS");
      }
      const account = connectAccount();
      if (route === "approve" && !flags.yes) await confirmApproval(account, id);
      const { approval } = await account.request("POST", `/v1/approvals/${id}/${route}`);
      if (!json) {
        console.log(
          route === "approve"
            ? `Approved ${id}. The agent can send this write once, within 15 minutes.`
            : `Denied ${id}. Nothing will be sent.`,
        );
      }
      return { approval };
    },
  );
}
