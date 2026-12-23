import { loadUserConfig, resolveDefaultBlueprintsDir, saveUserConfig } from "../config/user-config.js";
import { plainText } from "../engine/plain-text.js";
import { BlueprintRegistry } from "../registry/store.js";
import { countQueuedWriteReports, discardQueuedWriteReports, writeReportTarget } from "../registry/write-reports.js";
import { CliError, connectAccount, formatWhen, runAccountCommand } from "./account-client.js";
import { ACCOUNT_HELP, REPAIRS_HELP, REPORT_WRITES_HELP } from "./help.js";

interface Repair {
  blueprintId: string;
  fromVersion: number;
  toVersion: number;
  reason: string;
  whatChanged: string;
  at: string;
}

/** The program can be newer than the server it talks to, ours or a company's own. */
function serverIsOlder(what: string): CliError {
  return new CliError(`The server of this account cannot ${what} yet. It needs a newer version of webrail.`, "SERVER_TOO_OLD");
}

async function runRepairs(args: string[]): Promise<void> {
  const options = { days: { type: "string" }, webhook: { type: "string" } } as const;
  await runAccountCommand(args, REPAIRS_HELP, options, async ({ positionals, flags, json }) => {
    if (positionals.length > 0) throw new CliError(`Unexpected argument "${positionals[0]}".`, "INVALID_ARGS");
    const account = connectAccount();
    if (typeof flags.webhook === "string") {
      const url = flags.webhook === "off" ? "" : flags.webhook;
      const { policy } = await account.request("PATCH", "/v1/account/policy", { repairWebhookUrl: url });
      if (typeof policy?.repairWebhookConfigured !== "boolean") throw serverIsOlder("send repairs to a webhook");
      if (!json) {
        console.log(
          policy.repairWebhookConfigured
            ? `New repairs are sent to ${policy.repairWebhookPreview}.`
            : "Repairs are no longer sent to a webhook.",
        );
      }
      return { repairWebhookConfigured: policy.repairWebhookConfigured, repairWebhook: policy.repairWebhookPreview };
    }

    const days = Number(flags.days ?? 30);
    if (!Number.isInteger(days) || days < 1 || days > 180) {
      throw new CliError("--days must be a whole number from 1 to 180.", "INVALID_ARGS");
    }
    const answer = await account.request("GET", `/v1/account/drift?days=${days}`);
    if (!Array.isArray(answer.repairs)) throw serverIsOlder("list repairs");
    const registry = new BlueprintRegistry(resolveDefaultBlueprintsDir());
    const repairs = (answer.repairs as Repair[]).map((raw) => {
      const repair = { ...raw, reason: plainText(raw.reason), whatChanged: plainText(raw.whatChanged) };
      const slash = repair.blueprintId.indexOf("/");
      const local = registry.get(repair.blueprintId.slice(0, slash), repair.blueprintId.slice(slash + 1));
      return { ...repair, localCopy: !local ? "none" : local.version >= repair.toVersion ? "repaired" : "older" };
    });
    if (!json) {
      const copyText = {
        none: "",
        repaired: "\n  Your copy has the fix.",
        older: "\n  Your copy picks up the fix the next time it fails.",
      };
      console.log(
        repairs.length === 0
          ? `No action you use needed a repair in the last ${days} days.`
          : repairs
              .map(
                (r) =>
                  `${r.blueprintId}  repaired ${formatWhen(r.at)} (version ${r.fromVersion} to ${r.toVersion})\n  ${r.whatChanged}\n  Why: ${r.reason}${copyText[r.localCopy as keyof typeof copyText]}`,
              )
              .join("\n\n"),
      );
      if (!answer.repairWebhookConfigured) {
        console.log("\nGet told right away: webrail account repairs --webhook <url>");
      }
    }
    return { days, repairs, repairWebhookConfigured: answer.repairWebhookConfigured };
  });
}

async function runReportWrites(args: string[]): Promise<void> {
  await runAccountCommand(args, REPORT_WRITES_HELP, {}, async ({ positionals, json }) => {
    const [action = "status", extra] = positionals;
    if (extra !== undefined || !["on", "off", "status"].includes(action)) {
      throw new CliError("Use on, off or status.", "INVALID_ARGS");
    }
    if (action === "on") {
      const account = connectAccount();
      const { orgId } = await account.request("GET", "/v1/keys/me");
      // An empty report is refused by a server that takes reports, and unknown to one that does not.
      await account.request("POST", "/v1/account/audit/writes", { orgId, writes: [] }).catch((err: CliError) => {
        if (err.code === "HTTP_400" || /^writes must be/.test(err.message)) return;
        throw /^(?:HTTP_404|NOT_FOUND)$/.test(err.code) || /not found/i.test(err.message) ? serverIsOlder("take reports of local writes") : err;
      });
      saveUserConfig({ reportWrites: { registry: account.registry, orgId } });
    } else if (action === "off") {
      saveUserConfig({ reportWrites: undefined });
      discardQueuedWriteReports();
    }
    const agreed = loadUserConfig().reportWrites;
    const active = writeReportTarget() !== undefined;
    const waiting = countQueuedWriteReports();
    if (!json) {
      console.log(
        !agreed
          ? "Off. Writes made on this machine are not reported to anyone."
          : active
            ? `On. Writes made on this machine are reported to ${agreed.orgId} on ${agreed.registry}.${waiting > 0 ? ` ${waiting} wait to be sent.` : ""}`
            : `On for ${agreed.orgId} on ${agreed.registry}, but this machine is connected to another account, so nothing is reported.`,
      );
    }
    return { reportWrites: Boolean(agreed), active, waiting, ...(agreed ?? {}) };
  });
}

export async function runAccountGroup(args: string[]): Promise<void> {
  const [command, ...rest] = args;
  if (command === "repairs") return runRepairs(rest);
  if (command === "report-writes") return runReportWrites(rest);
  if (!command || command === "--help" || command === "-h") {
    console.log(ACCOUNT_HELP);
    return;
  }
  await runAccountCommand(rest, ACCOUNT_HELP, {}, async () => {
    throw new CliError(`Unknown command "account ${command}".`, "INVALID_ARGS", "Run `webrail account --help`.");
  });
}
