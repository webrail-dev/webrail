import { createInterface } from "node:readline/promises";
import { sharingFor } from "../config/sharing.js";
import { loadUserConfig, resolveDefaultBlueprintsDir, saveUserConfig } from "../config/user-config.js";
import { plainText } from "../engine/plain-text.js";
import { BlueprintRegistry } from "../registry/store.js";
import { countQueuedWriteReports, discardQueuedWriteReports, writeReportTarget } from "../registry/write-reports.js";
import { CliError, connectAccount, formatWhen, runAccountCommand } from "./account-client.js";
import { previewShape, sharingTarget } from "../registry/signed-in-share.js";
import { ACCOUNT_HELP, REPAIRS_HELP, REPORT_WRITES_HELP, SHARE_SIGNED_IN_HELP, SHARE_TEAM_HELP } from "./help.js";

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

/** An agent can type a command as well. What leaves this computer is for the person to say. */
async function askPerson(command: string, about: string, question: string): Promise<boolean> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new CliError(`Only a person can turn this on. Run \`webrail account ${command} on\` in a terminal yourself.`, "CONFIRMATION_REQUIRED");
  }
  console.log(about);
  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  const said = await prompt.question(`${question} [y/N] `).finally(() => prompt.close());
  const isYes = /^y(?:es)?$/i.test(said.trim());
  if (!isYes) console.log("Nothing was changed.");
  return isYes;
}

const TEAM_SPACE =
  "Actions of sites you sign in to are private and stay on this computer. Your team can have them as well: the site, the requests and the rules for reading the answers are then kept in your team's own space. Cookies, passwords and results stay here.";

async function runShareTeam(args: string[]): Promise<void> {
  await runAccountCommand(args, SHARE_TEAM_HELP, {}, async ({ positionals, json }) => {
    const [action = "status", extra] = positionals;
    if (extra !== undefined || !["on", "off", "status"].includes(action)) throw new CliError("Use on, off or status.", "INVALID_ARGS");
    if (action === "off") saveUserConfig({ shareTeam: undefined });
    if (action === "on" && !sharingFor().team) {
      const account = connectAccount();
      // Asked without showing any action: a plan without a team space must not get to see one.
      const { orgId, tier } = await account.request("GET", "/v1/keys/me");
      if (tier === "free") {
        throw new CliError("This account has no team space. It is part of the company plan: hello@webrail.dev. Private actions on your own computer stay free.", "PRO_PLAN_REQUIRED");
      }
      if (await askPerson("share-team", TEAM_SPACE, `Keep private actions in the space of ${orgId} as well?`)) saveUserConfig({ shareTeam: { registry: account.registry, orgId } });
    }
    const agreed = loadUserConfig().shareTeam;
    const { team } = sharingFor();
    if (!json) {
      console.log(
        team ? `On. Private actions are kept in the space of ${agreed!.orgId} on ${agreed!.registry} as well. Turn it off: webrail account share-team off`
        : agreed ? `On for ${agreed.orgId} on ${agreed.registry}, but this computer is offline or connected to another account, so nothing is sent.`
        : "Off. Nothing about your private actions leaves this computer.",
      );
    }
    return { shareTeam: Boolean(agreed), active: team, ...(agreed ?? {}) };
  });
}

async function runShareSignedIn(args: string[]): Promise<void> {
  await runAccountCommand(args, SHARE_SIGNED_IN_HELP, {}, async ({ positionals, json }) => {
    const [action = "status", site, name, extra] = positionals;
    if (action === "preview") {
      if (!site || !name || extra !== undefined) throw new CliError("Say which one: webrail account share-signed-in preview <site> <action>.", "INVALID_ARGS");
      const saved = new BlueprintRegistry(resolveDefaultBlueprintsDir()).get(site, name);
      if (!saved) throw new CliError(`There is no saved action "${plainText(name)}" for ${plainText(site)}.`, "NOT_FOUND");
      const preview = previewShape(saved);
      if (!json) {
        console.log(
          preview.shared
            ? `First these fingerprints:\n${preview.fingerprints.map((f) => `  ${f}`).join("\n")}\nOnly if five companies have the same one, the shape behind it. The most general of them:\n${JSON.stringify(preview.shape, null, 2).split("\n").map((line) => `${/^ */.exec(line)![0]}${plainText(line)}`).join("\n")}`
            : `Nothing is sent for this action: ${preview.reason}.`,
        );
      }
      return preview;
    }
    if (site !== undefined || !["on", "off", "status"].includes(action)) throw new CliError("Use on, off, status or preview.", "INVALID_ARGS");
    if (action === "on") {
      const account = connectAccount();
      const { orgId } = await account.request("GET", "/v1/keys/me");
      // Agreeing to something the server does not do would only look as if it worked.
      await account.request("GET", "/v1/signed-in/templates?domain=example.com").catch((err: CliError) => {
        throw /^(?:HTTP_404|NOT_FOUND|NOT_ENABLED)$/.test(err.code) || /not found/i.test(err.message)
          ? new CliError("The server of this account does not collect actions of signed-in sites. Nothing was changed.", "NOT_ENABLED")
          : err;
      });
      if (await askPerson("share-signed-in", SHARE_SIGNED_IN_HELP, "Take part in this?")) saveUserConfig({ shareSignedIn: { registry: account.registry, orgId } });
    } else if (action === "off") saveUserConfig({ shareSignedIn: undefined });
    const agreed = loadUserConfig().shareSignedIn;
    const active = sharingTarget() !== undefined;
    if (!json) {
      console.log(
        !agreed ? "Off. Nothing that is read with a sign-in leaves this machine."
        : active ? `On, with ${agreed.registry}. See what is sent for an action: webrail account share-signed-in preview <site> <action>`
        : `On for ${agreed.orgId} on ${agreed.registry}, but this machine is offline or connected to another account, so nothing is sent.`,
      );
    }
    return { shareSignedIn: Boolean(agreed), active, ...(agreed ?? {}) };
  });
}

export async function runAccountGroup(args: string[]): Promise<void> {
  const [command, ...rest] = args;
  if (command === "repairs") return runRepairs(rest);
  if (command === "report-writes") return runReportWrites(rest);
  if (command === "share-team") return runShareTeam(rest);
  if (command === "share-signed-in") return runShareSignedIn(rest);
  if (!command || command === "--help" || command === "-h") {
    console.log(ACCOUNT_HELP);
    return;
  }
  await runAccountCommand(rest, ACCOUNT_HELP, {}, async () => {
    throw new CliError(`Unknown command "account ${command}".`, "INVALID_ARGS", "Run `webrail account --help`.");
  });
}
