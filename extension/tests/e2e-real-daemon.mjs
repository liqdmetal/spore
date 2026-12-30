// Real-daemon E2E: extension -> real `spore web` binary (built from this repo,
// with /e2/status) -> stub DERO wallet JSON-RPC.
//
// Proves the extension against the actual Go daemon: authenticated status,
// the poll loop reaching get_transfers on the wallet RPC, and the daemon's own
// error text surfacing in the panel when a recipient has no pinned key.
//
// Run: SPORE_BIN=C:/path/to/spore.exe node tests/e2e-real-daemon.mjs

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  killChromium,
  launchChromium,
  loadExtension,
  openExtensionPage,
  sleep,
  waitFor,
} from "./harness.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "..");
const TOKEN = "real-daemon-token";

const SPORE_BIN = process.env.SPORE_BIN;
if (!SPORE_BIN || !fs.existsSync(SPORE_BIN)) {
  console.log("SKIP: set SPORE_BIN to a spore binary built from this repo (needs GET /e2/status)");
  process.exit(0);
}

function startWalletStub() {
  const state = { calls: [] };
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      let msg = {};
      try {
        msg = JSON.parse(body || "{}");
      } catch {}
      const method = msg.method || "";
      state.calls.push(method);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id ?? null,
          result: method === "get_transfers" ? { entries: [] } : {},
        })
      );
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}/json_rpc`,
        state,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "spore-real-e2e-"));
  const kit = path.join(tmp, "kit");
  const bodies = path.join(tmp, "bodies");
  const init = spawnSync(SPORE_BIN, ["init", "-dir", kit], { encoding: "utf8" });
  if (init.status !== 0) throw new Error("spore init failed: " + init.stderr + init.stdout);

  const wallet = await startWalletStub();
  const webPort = 19195;
  const listen = `127.0.0.1:${webPort}`;
  const base = `http://${listen}`;
  const web = spawn(
    SPORE_BIN,
    [
      "web",
      "-listen",
      listen,
      "-token",
      TOKEN,
      "-e2-dir",
      kit,
      "-store",
      "disk://" + bodies,
      "-wallet-rpc",
      wallet.url,
      "-allow-browser-spend",
    ],
    { stdio: "ignore", windowsHide: true }
  );

  const checks = [];
  const check = (name, ok, detail = "") => {
    checks.push({ name, ok: !!ok });
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " — " + detail : ""}`);
  };

  let browser;
  try {
    // 1. The real daemon's status route.
    const st = await waitFor(
      async () => {
        try {
          const r = await fetch(base + "/e2/status", { headers: { Authorization: "Bearer " + TOKEN } });
          if (!r.ok) return null;
          return r.json();
        } catch {
          return null;
        }
      },
      { timeout: 20000, label: "real spore web /e2/status" }
    );
    check(
      "/e2/status reports e2 + send enabled on the real daemon",
      st.ok === true && st.e2 === true && st.can_send === true && st.can_recv === true && st.chain === "dero",
      JSON.stringify(st)
    );
    const unauth = await fetch(base + "/e2/status");
    check("/e2/status without token is 401", unauth.status === 401, "status " + unauth.status);

    // 2. Extension against the real daemon.
    browser = await launchChromium();
    const { cdp, extId } = await loadExtension(browser, EXT_DIR);
    const panel = await openExtensionPage(cdp, extId, "sidepanel.html", `document.getElementById("conn")`);
    await cdp.eval(
      panel.sessionId,
      `chrome.storage.local.set({ baseUrl: ${JSON.stringify(base)}, token: ${JSON.stringify(TOKEN)} }).then(() => true)`
    );
    await cdp.send("Page.navigate", { url: panel.url }, panel.sessionId);
    await sleep(300);
    await waitFor(
      () => cdp.eval(panel.sessionId, `document.readyState === "complete" && !!document.getElementById("conn")`),
      { label: "panel reload" }
    );
    const chip = await waitFor(
      () =>
        cdp
          .eval(panel.sessionId, `document.getElementById("connLabel").textContent`)
          .then((v) => (v === "connected" ? v : null)),
      { timeout: 15000, label: "connected chip from real daemon" }
    );
    check("panel shows connected against real spore web", chip === "connected");

    // 3. The poll loop really reached the wallet RPC via the daemon.
    await waitFor(() => wallet.state.calls.includes("get_transfers"), {
      timeout: 12000,
      label: "get_transfers call on wallet RPC",
    });
    check("poll loop drove the daemon's get_transfers RPC", true, `rpc calls=${JSON.stringify(wallet.state.calls)}`);

    // 4. Sending to an unpinned recipient surfaces the daemon's own refusal.
    await cdp.eval(
      panel.sessionId,
      `(() => {
        const to = document.getElementById("to");
        const msg = document.getElementById("msg");
        to.value = "dero1qyunknownrecipient0000000000000000000000000000000000000000";
        to.dispatchEvent(new Event("input", { bubbles: true }));
        msg.value = "should be refused without a pinned key";
        msg.dispatchEvent(new Event("input", { bubbles: true }));
        document.getElementById("send").click();
        return true;
      })()`
    );
    const banner = await waitFor(
      () =>
        cdp
          .eval(
            panel.sessionId,
            `(() => { const b = document.getElementById("banner"); return b && !b.hidden ? document.getElementById("bannerText").textContent : ""; })()`
          )
          .then((v) => (v && !/refused the token/.test(v) ? v : null)),
      { timeout: 15000, label: "daemon refusal banner" }
    );
    check(
      "unpinned recipient refusal is shown in the panel",
      /pinned|contact|unknown|not found|mail/i.test(banner),
      banner.slice(0, 140)
    );

    // 5. No outgoing bubble was added for the refused message.
    const bubbles = await cdp.eval(panel.sessionId, `document.querySelectorAll(".msg.out .bubble").length`);
    check("refused send added no outgoing bubble", bubbles === 0, `out bubbles=${bubbles}`);

    const failed = checks.filter((c) => !c.ok);
    console.log(`\n${checks.length - failed.length}/${checks.length} checks passed`);
    if (failed.length) throw new Error("real-daemon E2E checks failed: " + failed.map((f) => f.name).join("; "));
  } finally {
    if (browser) {
      try {
        browser.cdp?.close();
      } catch {}
      await killChromium(browser.child);
      try {
        fs.rmSync(browser.profile, { recursive: true, force: true });
      } catch {}
    }
    try {
      web.kill();
    } catch {}
    await wallet.close();
    await sleep(400);
    try {
      fs.rmSync(tmp, { recursive: true, force: true });
    } catch {}
  }
}

main().catch((e) => {
  console.error("REAL-DAEMON E2E FAILED:", e.message);
  process.exit(1);
});
