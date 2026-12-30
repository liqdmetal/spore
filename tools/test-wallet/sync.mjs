// Relay confirmed pointer records via the operator's existing SSH aliases.
// No signing, SSH agent forwarding, shell interpolation of data or local files.
import { spawnSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";

const [network, source, adapter, receiver, inbox, polls = "1", ...extra] = process.argv.slice(2);
const host = s => !!s && /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(s);
const path = s => !!s && /^\/[a-zA-Z0-9_./-]+$/.test(s);
if (!["namada", "zano"].includes(network) || !host(source) || !host(receiver) ||
    !path(adapter) || !path(inbox) || !/^[1-9]\d*$/.test(polls) || +polls > 60 || extra.length) {
  console.error("Usage: node sync.mjs NETWORK SOURCE /adapter RECEIVER /inbox.py [1-60]");
  process.exit(2);
}

function ssh(alias, command, input) {
  const r = spawnSync("ssh", ["-T", "-a", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
    "-oClearAllForwardings=yes", alias, command], { input, timeout: 85000, maxBuffer: 1 << 20 });
  if (r.error || r.status !== 0 || r.stdout.length > (1 << 20)) {
    throw Error("SSH or adapter failed");
  }
  return r.stdout;
}

try {
  for (let i = 0; i < +polls; i++) {
    if (i) await delay(30000);
    const raw = ssh(source, adapter, JSON.stringify({network, action: "list"}));
    const page = JSON.parse(raw);
    const rows = network === "zano" ? page.history.transfers : page.notes;
    if (page.network !== network || !Array.isArray(rows)) throw Error("invalid wallet reply");
    ssh(receiver, inbox + " --import " + network, raw);
    console.log(network, "confirmed records synchronized", rows.length);
  }
} catch {
  console.error("Sync failed. Check SSH, adapters and receiver state before restarting.");
  process.exitCode = 1;
}
