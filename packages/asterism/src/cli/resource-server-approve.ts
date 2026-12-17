/* eslint-disable no-console -- operator CLI; stdout/stderr is its interface */
// The interactive `resource-server approve` flow, kept apart from the command
// file (which runs main on import) so it can be unit tested.
import { createInterface } from "node:readline/promises";
import { approveResourceServer, isResourceServerApproved, previewResourceServer, type ResourceServerStatus } from "../resource-servers/service.js";
import type { ResourceServerCommand } from "./resource-server-args.js";

const ACTOR = "cli";

/** Asks a yes/no question on the terminal. Refuses to guess without one: a
 * non-interactive run has to say --yes. */
async function confirm(question: string): Promise<boolean> {
  if (!process.stdin.isTTY) throw new Error("Not a terminal; pass --yes to approve without being asked");
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    return /^y(es)?$/i.test((await rl.question(`${question} [y/N] `)).trim());
  } finally {
    rl.close();
  }
}

/** Shows what is being approved (link_url included), then approves exactly that
 * document: the fingerprint makes the service refuse if it changes meanwhile.
 * Returns the process exit code. */
export async function runApprove(
  cmd: Extract<ResourceServerCommand, { command: "approve" }>,
  printStatus: (s: ResourceServerStatus) => void
): Promise<number> {
  if (await isResourceServerApproved(cmd.identifier)) throw new Error(`${cmd.identifier} is already approved`);
  const preview = await previewResourceServer(cmd.identifier, cmd.internal);
  if (!preview.ok) {
    console.error(`Cannot approve ${cmd.identifier}: ${preview.error}`);
    return 1;
  }
  const md = preview.metadata;
  console.log(`Metadata published by ${cmd.identifier}:`);
  console.log(`  name:     ${md.resourceName ?? "(none)"}`);
  console.log(`  scopes:   ${md.scopes.map((sc) => sc.name).join(", ")}`);
  console.log(`  link_url: ${md.linkUrl ?? "(none)"}${md.linkUrl ? "  (approving stores it as where users are sent after consent)" : ""}`);
  if (preview.linkWarning) console.log(`  WARNING: ${preview.linkWarning}`);
  if (!cmd.yes && !(await confirm("Approve this server?"))) {
    console.log("Not approved.");
    return 1;
  }
  const s = await approveResourceServer(
    { identifier: cmd.identifier, displayName: cmd.name, internal: cmd.internal, releaseClaims: cmd.releaseClaims, fingerprint: preview.fingerprint },
    ACTOR
  );
  console.log(`Approved ${s.identifier}`);
  printStatus(s);
  return 0;
}
