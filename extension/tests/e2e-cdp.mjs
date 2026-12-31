// End-to-end test of the real extension: loads the unpacked extension into
// headless Chrome (--headless=new supports --load-extension in Chrome for
// Testing/Chromium; branded Chrome may refuse on some versions), opens the
// side panel page, drives the UI against a mock `spore web`, and checks the
// DOM, storage and wire traffic.
//
// Run: node tests/e2e-cdp.mjs   (set CHROME_PATH to override the browser)

import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { startMockServer } from "./mock-spore-web.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "..");
const TOKEN = "e2e-token";
const BOB = "dero1qbob00000000000000000000000000000000000000000000000000000000000000000000000";

const CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
].filter(Boolean);

function playwrightChromium() {
  // Playwright ships an unbranded Chromium, which still honours --load-extension
  // (branded Chrome 137+ ignores the flag).
  const roots = [
    process.env.PLAYWRIGHT_BROWSERS_PATH,
    path.join(os.homedir(), "AppData", "Local", "ms-playwright"),
    path.join(os.homedir(), ".cache", "ms-playwright"),
    path.join(os.homedir(), "Library", "Caches", "ms-playwright"),
  ].filter(Boolean);
  for (const root of roots) {
    let entries = [];
    try {
      entries = fs.readdirSync(root).filter((n) => /^chromium-\d+$/.test(n)).sort().reverse();
    } catch {
      continue;
    }
    for (const e of entries) {
      for (const rel of [
        "chrome-win64/chrome.exe",
        "chrome-win/chrome.exe",
        "chrome-linux/chrome",
        "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
      ]) {
        const p = path.join(root, e, rel);
        if (fs.existsSync(p)) return p;
      }
    }
  }
  return null;
}

function findChrome() {
  const candidates = [process.env.CHROME_PATH, playwrightChromium(), ...CHROME_CANDIDATES.slice(1)].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("No Chromium/Chrome binary found; set CHROME_PATH (branded Chrome 137+ refuses --load-extension)");
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(fn, { timeout = 15000, interval = 150, label = "condition" } = {}) {
  const start = Date.now();
  let lastErr;
  while (Date.now() - start < timeout) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) {
      lastErr = e;
    }
    await sleep(interval);
  }
  throw new Error(`Timed out waiting for ${label}${lastErr ? " (" + lastErr.message + ")" : ""}`);
}

class CDP {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.id = 0;
    this.pending = new Map();
  }
  async open() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((res, rej) => {
      this.ws.addEventListener("open", res, { once: true });
      this.ws.addEventListener("error", () => rej(new Error("CDP websocket error: " + this.wsUrl)), { once: true });
    });
    this.ws.addEventListener("message", (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { res, rej } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) rej(new Error(m.error.message || JSON.stringify(m.error)));
        else res(m.result);
      }
    });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    const msg = { id, method, params };
    if (sessionId) msg.sessionId = sessionId;
    return new Promise((res, rej) => {
      this.pending.set(id, { res, rej });
      this.ws.send(JSON.stringify(msg));
    });
  }
  close() {
    try {
      this.ws.close();
    } catch {}
  }
}

async function evalIn(cdp, sessionId, expression, { awaitPromise = true } = {}) {
  const r = await cdp.send(
    "Runtime.evaluate",
    { expression, awaitPromise, returnByValue: true },
    sessionId
  );
  if (r.exceptionDetails) {
    const d = r.exceptionDetails.exception?.description || r.exceptionDetails.text;
    throw new Error("evaluate failed: " + d + "\n---\n" + expression);
  }
  return r.result?.value;
}

async function httpJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  return res.json();
}

async function main() {
  const chromePath = findChrome();
  const mock = await startMockServer({ token: TOKEN });
  const port = await freePort();
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "spore-ext-e2e-"));
  const extArg = EXT_DIR.replace(/\\/g, "/");
  const chrome = spawn(
    chromePath,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "--enable-unsafe-extension-debugging",
      `--user-data-dir=${profile}`,
      `--remote-debugging-port=${port}`,
      "about:blank",
    ],
    { stdio: "ignore", windowsHide: true }
  );

  let cdp;
  const checks = [];
  const check = (name, ok, detail = "") => {
    checks.push({ name, ok: !!ok, detail });
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " — " + detail : ""}`);
  };

  try {
    // 1. Browser-level CDP, then load the unpacked extension through the
    //    Extensions domain (reliable in headless; --load-extension is ignored
    //    by branded Chrome 137+).
    const version = await waitFor(
      async () => {
        try {
          return await httpJSON(`http://127.0.0.1:${port}/json/version`);
        } catch {
          return null;
        }
      },
      { timeout: 20000, label: "DevTools endpoint" }
    );
    cdp = new CDP(version.webSocketDebuggerUrl);
    await cdp.open();
    // Simulate a bridge left open before the extension was installed.
    const stale = await cdp.send("Target.createTarget", {url: mock.url + "/bridge?stale=1"});
    const old = await cdp.send("Target.attachToTarget", {targetId: stale.targetId, flatten: true});
    await waitFor(() => evalIn(cdp, old.sessionId, "!!window.__mockWalletCalls").catch(() => false),
      {label: "pre-install bridge loaded"});
    const loaded = await cdp.send("Extensions.loadUnpacked", {
      path: process.platform === "win32" ? EXT_DIR.replace(/\//g, "\\") : EXT_DIR,
    });
    const extId = loaded.id;
    console.log("extension id:", extId);

    // 2. Open the side panel page in a tab.
    const panelUrl = `chrome-extension://${extId}/sidepanel.html`;
    const { targetId } = await cdp.send("Target.createTarget", { url: panelUrl });
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
    await cdp.send("Runtime.enable", {}, sessionId);
    await cdp.send("Page.enable", {}, sessionId);

    const waitReady = () =>
      waitFor(
        () => evalIn(cdp, sessionId, `document.readyState === "complete" && !!document.getElementById("conn")`),
        { label: "side panel DOM ready" }
      ).catch(async (e) => {
        try {
          const dbg = await evalIn(
            cdp,
            sessionId,
            `JSON.stringify({href: location.href, title: document.title, ready: document.readyState, html: (document.body?.innerText || "").slice(0, 300), ext: typeof chrome !== "undefined" && !!(chrome.runtime && chrome.runtime.id)})`
          );
          console.error("DEBUG sidepanel state:", dbg);
        } catch (e2) {
          console.error("DEBUG evaluate failed:", e2.message);
        }
        throw e;
      });

    await waitReady();

    // 3. Configure the extension (daemon URL + token + contact) and reload.
    await evalIn(
      cdp,
      sessionId,
      `chrome.storage.local.set(${JSON.stringify({
        baseUrl: mock.url,
        token: TOKEN,
        contacts: [{ addr: BOB, nick: "bob" }],
      })}).then(() => true)`
    );
    await cdp.send("Page.navigate", { url: panelUrl }, sessionId);
    await sleep(300);
    await waitReady();

    // 4. Status probe reaches the mock with the token and shows connected.
    await waitFor(
      () => evalIn(cdp, sessionId, `document.getElementById("connLabel").textContent`),
      { timeout: 15000, label: "connection status" }
    ).then(async () => {
      const label = await waitFor(
        () =>
          evalIn(cdp, sessionId, `document.getElementById("connLabel").textContent`).then((v) =>
            v === "connected" ? v : null
          ),
        { timeout: 15000, label: "connected chip" }
      );
      check("status probe shows connected", label === "connected", `chip=${label}`);
    });
    check("status call authorized with bearer token", mock.state.statusCalls >= 1, `calls=${mock.state.statusCalls}`);
    check("status probe did not drain /e2/recv", mock.state.recvCalls <= 2, `recvCalls=${mock.state.recvCalls} (panel init poll is expected)`);

    // 4b. DERO wallet strip: balance from /wallet/status, address detail, send.
    const balText = await waitFor(
      () =>
        evalIn(
          cdp,
          sessionId,
          `(() => { const s = document.getElementById("walletStrip"); return s && !s.hidden ? document.getElementById("walletBal").textContent : ""; })()`
        ).then((v) => (v === "1.23456" ? v : null)),
      { timeout: 12000, interval: 200, label: "wallet strip balance" }
    );
    check("wallet strip shows the daemon balance", balText === "1.23456", `balance=${balText}`);
    await evalIn(cdp, sessionId, `(() => { document.getElementById("walletToggle").click(); return true; })()`);
    const addrShown = await evalIn(
      cdp,
      sessionId,
      `(() => { const d = document.getElementById("walletDetail"); return d && !d.hidden ? document.getElementById("walletAddr").textContent : ""; })()`
    );
    check(
      "wallet address detail reveals the DERO address",
      addrShown === mock.state.wallet.address,
      addrShown.slice(0, 24)
    );
    await evalIn(
      cdp,
      sessionId,
      `(() => {
        document.getElementById("walletSendToggle").click();
        const to = document.getElementById("walletTo");
        const amt = document.getElementById("walletAmt");
        to.value = ${JSON.stringify(BOB)};
        to.dispatchEvent(new Event("input", { bubbles: true }));
        amt.value = "0.5";
        amt.dispatchEvent(new Event("input", { bubbles: true }));
        document.getElementById("walletSendBtn").click();
        return true;
      })()`
    );
    await waitFor(() => mock.state.wallet.sends.length === 1, { timeout: 10000, label: "POST /wallet/send" });
    check(
      "wallet send posts destination + DERO amount",
      mock.state.wallet.sends[0].to === BOB && mock.state.wallet.sends[0].amount === "0.5",
      JSON.stringify(mock.state.wallet.sends[0])
    );
    const wmsg = await waitFor(
      () =>
        evalIn(
          cdp,
          sessionId,
          `(() => { const m = document.getElementById("walletMsg"); return m && !m.hidden ? m.textContent : ""; })()`
        ).then((v) => (/sent 0\.5 DERO/.test(v) ? v : null)),
      { timeout: 8000, label: "wallet send confirmation" }
    );
    check("wallet send shows tx confirmation", /sent 0\.5 DERO · tx mockwtx/.test(wmsg), wmsg);
    const balAfter = await waitFor(
      () =>
        evalIn(cdp, sessionId, `document.getElementById("walletBal").textContent`).then((v) =>
          v === "0.73456" ? v : null
        ),
      { timeout: 8000, interval: 200, label: "balance refresh after send" }
    );
    check("balance refreshes after send", balAfter === "0.73456", `balance=${balAfter}`);

    // 5. Send a message through the UI.
    const SEND_TEXT = "hello from the side panel";
    await evalIn(
      cdp,
      sessionId,
      `(() => {
        const to = document.getElementById("to");
        const msg = document.getElementById("msg");
        to.value = "bob";
        to.dispatchEvent(new Event("input", { bubbles: true }));
        msg.value = ${JSON.stringify(SEND_TEXT)};
        msg.dispatchEvent(new Event("input", { bubbles: true }));
        document.getElementById("send").click();
        return true;
      })()`
    );
    await waitFor(() => mock.state.sends.length === 1, { timeout: 10000, label: "POST /e2/send" });
    check(
      "send posts resolved contact address + text",
      mock.state.sends[0].to === BOB && mock.state.sends[0].msg === SEND_TEXT,
      JSON.stringify(mock.state.sends[0]).slice(0, 120)
    );
    const outText = await waitFor(
      () =>
        evalIn(cdp, sessionId, `document.querySelector(".msg.out .bubble")?.textContent || ""`).then((v) =>
          v === SEND_TEXT ? v : null
        ),
      { timeout: 8000, label: "outgoing bubble rendered" }
    );
    check("outgoing bubble rendered", outText === SEND_TEXT);
    const composerCleared = await evalIn(cdp, sessionId, `document.getElementById("msg").value`);
    check("composer cleared after send", composerCleared === "");

    // 6. Incoming message arrives on the next poll (panel pushes /e2/recv every 4s).
    mock.enqueue({ txid: "intx0001", text: "incoming reply" });
    const inText = await waitFor(
      () =>
        evalIn(cdp, sessionId, `document.querySelector(".msg.in .bubble")?.textContent || ""`).then((v) =>
          v === "incoming reply" ? v : null
        ),
      { timeout: 12000, interval: 250, label: "incoming bubble rendered" }
    );
    check("incoming bubble rendered by the poll loop", inText === "incoming reply");

    // 7. Typed envelope renders as a card, never as the raw JSON plaintext.
    mock.enqueue({
      txid: "intx0002",
      text: '{"raw":"must-not-render","amount":2}',
      card: { kind: "receipt", summary: "payment received", amount: "2", asset: "DERO" },
    });
    await waitFor(
      () =>
        evalIn(cdp, sessionId, `document.querySelector(".card .kind")?.textContent || ""`).then((v) =>
          v === "receipt" ? v : null
        ),
      { timeout: 12000, interval: 250, label: "receipt card rendered" }
    );
    const threadText = await evalIn(cdp, sessionId, `document.getElementById("thread").textContent`);
    check("card rendered with kind + summary", /receipt/.test(threadText) && /payment received/.test(threadText));
    check("card hides raw JSON plaintext", !threadText.includes("must-not-render"));

    // 8. Dedupe: replaying a seen txid adds nothing.
    const before = await evalIn(cdp, sessionId, `chrome.storage.local.get("history").then(x => (x.history || []).length)`);
    mock.enqueue({ txid: "intx0001", text: "incoming reply" });
    await sleep(5000);
    const after = await evalIn(cdp, sessionId, `chrome.storage.local.get("history").then(x => (x.history || []).length)`);
    check("replayed txid is not duplicated", after === before, `before=${before} after=${after}`);

    // 9. Wrong token: reload with a bad token shows the auth error banner.
    await evalIn(cdp, sessionId, `chrome.storage.local.set({ token: "wrong-token" }).then(() => true)`);
    await cdp.send("Page.navigate", { url: panelUrl }, sessionId);
    await sleep(300);
    await waitReady();
    const bannerText = await waitFor(
      () =>
        evalIn(
          cdp,
          sessionId,
          `(() => { const b = document.getElementById("banner"); return b && !b.hidden ? document.getElementById("bannerText").textContent : ""; })()`
        ).then((v) => (/refused the token/.test(v) ? v : null)),
      { timeout: 15000, interval: 250, label: "auth error banner" }
    );
    check("wrong token shows auth error banner", /refused the token/.test(bannerText), bannerText.slice(0, 80));

    // 10. Options page: loads, tests the connection with the right token.
    const opt = await cdp.send("Target.createTarget", { url: `chrome-extension://${extId}/options.html` });
    const optAttach = await cdp.send("Target.attachToTarget", { targetId: opt.targetId, flatten: true });
    await cdp.send("Runtime.enable", {}, optAttach.sessionId);
    await waitFor(
      () => evalIn(cdp, optAttach.sessionId, `document.readyState === "complete" && !!document.getElementById("testConn")`),
      { label: "options page ready" }
    );
    await evalIn(
      cdp,
      optAttach.sessionId,
      `(() => { document.getElementById("baseUrl").value = ${JSON.stringify(mock.url)}; document.getElementById("token").value = ${JSON.stringify(TOKEN)}; document.getElementById("testConn").click(); return true; })()`
    );
    const optResult = await waitFor(
      () =>
        evalIn(
          cdp,
          optAttach.sessionId,
          `(() => { const r = document.getElementById("result"); return r && !r.hidden ? r.textContent : ""; })()`
        ).then((v) => (/^OK —/.test(v) ? v : null)),
      { timeout: 10000, label: "options Test connection OK" }
    );
    check("options Test connection reports OK", /^OK — connected/.test(optResult), optResult.slice(0, 90));

    // ---- EVM wallet bridge (EIP-6963 / EIP-1193 via content scripts) ----
    const noTab = await evalIn(cdp, optAttach.sessionId, `chrome.runtime.sendMessage({type:"spore:evm-wallet-connect", rdns:""})`);
    check(
      "wallet connect before any bridge tab explains itself",
      noTab && noTab.ok === false && /bridge tab/i.test(noTab.error || ""),
      JSON.stringify(noTab).slice(0, 140)
    );

    await evalIn(cdp, optAttach.sessionId, 'document.getElementById("openBridgeTab").click();true');
    const bridgeTarget = await waitFor(async () => {
      const { targetInfos } = await cdp.send("Target.getTargets", {});
      return targetInfos.find(t => t.url === mock.url + "/bridge")?.targetId;
    }, { label: "wallet-only bridge tab" });
    check("wallet setup opens a separate bridge instead of the chat inbox", !!bridgeTarget);
    check("stale bridge receives no wallet requests", await evalIn(cdp, old.sessionId, "window.__mockWalletCalls.length===0"));
    const { sessionId: bridgeSession } = await cdp.send("Target.attachToTarget", { targetId: bridgeTarget, flatten: true });
    await cdp.send("Runtime.enable", {}, bridgeSession);
    await waitFor(() => evalIn(cdp, bridgeSession, `!!window.__mockWalletCalls`).catch(() => false), {
      label: "bridge page ready",
    });

    const bridgeHello = await waitFor(
      () =>
        evalIn(cdp, optAttach.sessionId, `chrome.runtime.sendMessage({type:"spore:evm-wallet-state"})`).then((r) =>
          r && r.ok && r.bridgeTabs > 0 && r.providers && r.providers.length ? r : null
        ),
      { timeout: 10000, label: "bridge tab hello + provider announcement" }
    );
    check(
      "content-script relay announces the tab and the EIP-6963 provider",
      bridgeHello.providers[0].rdns === "app.phantom" && bridgeHello.providers[0].name === "Mock Phantom",
      `tabs=${bridgeHello.bridgeTabs} providers=${JSON.stringify(bridgeHello.providers)}`
    );

    await evalIn(cdp, optAttach.sessionId, `(() => { document.getElementById("evmConnect").click(); return true; })()`);
    const evmTxt = await waitFor(
      () =>
        evalIn(
          cdp,
          optAttach.sessionId,
          `(() => { const b = document.getElementById("evmStatus"); return b && !b.hidden ? b.textContent : ""; })()`
        ).then((v) => (/Connected: 0x1111|Connect failed/.test(v) ? v : null)),
      { timeout: 15000, label: "wallet connected in options" }
    );
    check(
      "Connect wallet shows the address + Base chain",
      evmTxt === "Connected: 0x1111111111111111111111111111111111111111 on Base (Mock Phantom)",
      evmTxt
    );

    const signed = await evalIn(
      cdp,
      optAttach.sessionId,
      `chrome.runtime.sendMessage({type:"spore:evm-wallet-call", method:"eth_sendTransaction", params:[{from:"0x1111111111111111111111111111111111111111", to:"0x2222222222222222222222222222222222222222", value:"0x0", data:"0xdeadbeef"}]})`
    );
    check(
      "eth_sendTransaction reaches the page wallet with its calldata",
      signed && signed.ok === true && String(signed.result).startsWith("0xdeadbeef"),
      JSON.stringify(signed).slice(0, 120)
    );
    const seen = await evalIn(cdp, bridgeSession, `window.__mockWalletCalls.map((c) => c.method)`);
    check(
      "provider saw requestAccounts + chainId + sendTransaction",
      ["eth_requestAccounts", "eth_chainId", "eth_sendTransaction"].every((m) => seen.includes(m)),
      JSON.stringify(seen)
    );

    // ---- EVM carrier: /e2/send answers {unsigned}; the panel signs via the wallet ----
    // The daemon cannot sign in EVM mode. The panel must take {unsigned} and
    // call eth_sendTransaction on the connected wallet with the daemon's
    // mailbox + calldata, then record the wallet's txid.
    mock.state.evm = true;
    // Step 9 switched the panel to a wrong token and never restored it; put
    // the right one back and reload the panel before the EVM carrier steps.
    await evalIn(cdp, sessionId, `chrome.storage.local.set({ token: ${JSON.stringify(TOKEN)} }).then(() => true)`);
    await cdp.send("Page.navigate", { url: panelUrl }, sessionId);
    await sleep(300);
    await waitReady();
    await waitFor(
      () => evalIn(cdp, sessionId, `document.getElementById("connLabel").textContent`).then((v) => (v === "connected" ? v : null)),
      { timeout: 15000, label: "panel reconnected with the right token" }
    );
    const outBefore = await evalIn(
      cdp,
      sessionId,
      `chrome.storage.local.get({history:[]}).then(s => s.history.filter(m => m.dir === "out").length)`
    );
    const EVM_TEXT = "evm carrier hello";
    await evalIn(
      cdp,
      sessionId,
      `(() => {
        const to = document.getElementById("to");
        const msg = document.getElementById("msg");
        to.value = "bob";
        to.dispatchEvent(new Event("input", { bubbles: true }));
        msg.value = ${JSON.stringify(EVM_TEXT)};
        msg.dispatchEvent(new Event("input", { bubbles: true }));
        document.getElementById("send").click();
        return true;
      })()`
    );
    await waitFor(() => mock.state.unsignedSends.length === 1, { timeout: 10000, label: "POST /e2/send returning {unsigned}" });
    const evmSendCalls = await waitFor(
      () =>
        evalIn(cdp, bridgeSession, `window.__mockWalletCalls.filter((c) => c.method === "eth_sendTransaction")`).then((a) =>
          a && a.length ? a : null
        ),
      { timeout: 10000, label: "wallet eth_sendTransaction for the unsigned deliver() tx" }
    );
    const evmTx = evmSendCalls[0].params[0];
    check(
      "panel routes the unsigned deliver() tx through the connected wallet",
      evmTx.from === "0x1111111111111111111111111111111111111111" &&
        evmTx.to === mock.state.evmMailbox &&
        evmTx.data === "0xdeadbeef" &&
        evmTx.value === "0x0",
      JSON.stringify(evmTx).slice(0, 220)
    );
    const evmOut = await waitFor(
      () =>
        evalIn(
          cdp,
          sessionId,
          `chrome.storage.local.get({history:[]}).then(s => s.history.find(m => m.dir === "out" && /^0xdeadbeef/.test(m.txid || "")) || null)`
        ).then((m) => (m ? m : null)),
      { timeout: 10000, label: "outgoing EVM history entry" }
    );
    check(
      "outgoing EVM entry records the wallet txid and via=evm",
      evmOut.via === "evm" && evmOut.txid === "0xdeadbeef" + "0".repeat(56) && evmOut.text === EVM_TEXT,
      JSON.stringify(evmOut).slice(0, 160)
    );
    const evmTxLabel = await waitFor(
      () =>
        evalIn(
          cdp,
          sessionId,
          `(() => { const t = [...document.querySelectorAll(".msg.out .tx")].map((e) => e.textContent).find((s) => s.startsWith("evm tx ")); return t || ""; })()`
        ).then((v) => v || null),
      { timeout: 8000, label: "evm tx label on the outgoing bubble" }
    );
    check("EVM outgoing bubble is labelled evm tx", /^evm tx 0xdeadbe/.test(evmTxLabel), evmTxLabel);

    const delivery = { txid: "0x" + "a".repeat(64), text: "Base inbox proof",
      base_slot: { recipient: "0x" + "1".repeat(40), sequence: "0" } };
    check("automatic burn defaults off", await evalIn(cdp, optAttach.sessionId,
      '!document.getElementById("autoBurn").checked'));
    mock.enqueue({ ...delivery, text: "Earlier delivery", txid: "0x" + "c".repeat(64),
      base_slot: { ...delivery.base_slot, sequence: "8" } });
    await evalIn(cdp, sessionId, 'chrome.runtime.sendMessage({type:"spore:recv"})');
    await waitFor(() => evalIn(cdp, sessionId,
      'document.querySelector(".burn-detail")?.textContent.includes("Auto-burn off")'),
      { label: "manual burn diagnostic" });
    check("saved recipient is distinct from daemon connection", await evalIn(cdp, sessionId,
      'document.querySelector(".burn-detail").textContent.includes("Saved wallet")'));
    check("Base wallet controls are visible in the inbox", await evalIn(cdp, sessionId,
      'document.getElementById("connectWallet").offsetWidth > 0 && !document.getElementById("panelAutoBurn").checked'));
    await evalIn(cdp, sessionId, 'document.getElementById("connectWallet").click();true');
    await waitFor(() => evalIn(cdp, sessionId, 'document.getElementById("baseState").textContent.includes("Saved")'),
      { timeout: 5000, label: "connect Phantom from inbox" });
    await evalIn(cdp, sessionId, 'document.getElementById("panelAutoBurn").click();true');
    await waitFor(() => evalIn(cdp, sessionId, 'chrome.storage.local.get("autoBurn").then(v=>v.autoBurn)'),
      { timeout: 3000, label: "auto burn preference saved" });
    mock.enqueue(delivery, delivery);
    await evalIn(cdp, sessionId, 'chrome.runtime.sendMessage({type:"spore:recv"})');
    const status = await waitFor(() => evalIn(cdp, sessionId,
      '[...document.querySelectorAll(".msg.in .burn-status")].at(-1)?.textContent || ""').then(s => s.includes("Burn verified") && s),
      { timeout: 12000, label: "Base slot verified empty after wallet confirmation" });
    check("Base inbox records verified burn receipt", status.includes("0xbbbbbb"));
    const inboxCount = await evalIn(cdp, sessionId,
      '[...document.querySelectorAll(".msg.in .bubble")].filter(el=>el.textContent==="Base inbox proof").length');
    check("Base inbox displays duplicate delivery once", inboxCount === 1);
    const burns = await evalIn(cdp, bridgeSession,
      'window.__mockWalletCalls.filter(c=>c.method==="eth_sendTransaction" && c.params[0].data.startsWith("0x9dc29fac"))');
    check("one zero-value burn targets recipient slot zero", burns.length === 1 &&
      burns[0].params[0].value === "0x0" && burns[0].params[0].to === "0x02df32b811760f84f7d85acd359bb2eb0a570fd7" &&
      burns[0].params[0].data === "0x9dc29fac" + "0".repeat(24) + "1".repeat(40) + "0".repeat(64));

    // Wrong chain: the wallet reports Ethereum (0x1) while the daemon expects
    // chain 8453. The panel must refuse before asking the wallet to sign.
    await cdp.send("Page.enable", {}, bridgeSession);
    await cdp.send("Page.navigate", { url: mock.url + "/bridge?chain=0x1" }, bridgeSession);
    await waitFor(
      () =>
        evalIn(cdp, bridgeSession, `document.readyState === "complete" && !!window.__mockWalletCalls`).catch(() => false),
      { timeout: 10000, label: "bridge page reloaded on chain 0x1" }
    );
    await waitFor(
      () =>
        evalIn(cdp, optAttach.sessionId, `chrome.runtime.sendMessage({type:"spore:evm-wallet-state"})`).then((r) =>
          r && r.ok && r.bridgeTabs > 0 && r.providers && r.providers.length ? r : null
        ),
      { timeout: 10000, label: "bridge relay back after reload" }
    );
    await evalIn(
      cdp,
      sessionId,
      `(() => {
        const to = document.getElementById("to");
        const msg = document.getElementById("msg");
        to.value = "bob";
        to.dispatchEvent(new Event("input", { bubbles: true }));
        msg.value = "evm wrong chain";
        msg.dispatchEvent(new Event("input", { bubbles: true }));
        document.getElementById("send").click();
        return true;
      })()`
    );
    const chainErr = await waitFor(
      () =>
        evalIn(
          cdp,
          sessionId,
          `(() => { const b = document.getElementById("banner"); return b && !b.hidden ? document.getElementById("bannerText").textContent : ""; })()`
        ).then((v) => (/expects chain 8453/.test(v || "") ? v : null)),
      { timeout: 12000, label: "chain mismatch banner" }
    );
    check(
      "wrong-chain wallet is refused with the chain names",
      /wallet is on Ethereum \(chain 1\) but the daemon expects chain 8453/.test(chainErr),
      chainErr.slice(0, 170)
    );
    const wrongChainCalls = await evalIn(
      cdp,
      bridgeSession,
      `window.__mockWalletCalls.filter((c) => c.method === "eth_sendTransaction").length`
    );
    check("no transaction was requested on the wrong chain", wrongChainCalls === 0, `sendTx calls=${wrongChainCalls}`);
    check("wrong network blocked before preparing a body", mock.state.unsignedSends.length === 1);
    await waitFor(() => evalIn(cdp, sessionId, '!document.getElementById("switchBase").hidden'), {label:"Base switch visible"});
    await evalIn(cdp, sessionId, 'document.getElementById("switchBase").click()');
    await waitFor(() => evalIn(cdp, sessionId, 'document.getElementById("baseState").textContent.includes("· Base")'), {label:"Base verified"});
    check("switch requires a separate send", mock.state.unsignedSends.length === 1 &&
      await evalIn(cdp, bridgeSession, 'window.__mockWalletCalls.filter(c => c.method === "wallet_switchEthereumChain").length === 1 && !window.__mockWalletCalls.some(c => c.method === "eth_sendTransaction")'));
    const outAfter = await evalIn(
      cdp,
      sessionId,
      `chrome.storage.local.get({history:[]}).then(s => s.history.filter(m => m.dir === "out").length)`
    );
    check("refused EVM send adds no outgoing message", outAfter === outBefore + 1, `out=${outAfter} before=${outBefore}`);

    await cdp.send("Target.closeTarget", { targetId: bridgeTarget });
    mock.enqueue({ ...delivery, text: "Closed bridge", txid: "0x" + "d".repeat(64),
      base_slot: { ...delivery.base_slot, sequence: "9" } });
    await evalIn(cdp, sessionId, 'chrome.runtime.sendMessage({type:"spore:recv"})');
    await waitFor(() => evalIn(cdp, sessionId, 'document.body.innerText.includes("Wallet bridge closed")'),
      { label: "closed bridge recovery hint" });
    await evalIn(cdp, sessionId, 'document.getElementById("connectWallet").click();true');
    await waitFor(() => evalIn(cdp, sessionId,
      'chrome.runtime.sendMessage({type:"spore:evm-wallet-state"}).then(r=>r.bridgeTabs && !document.getElementById("connectWallet").disabled && document.getElementById("baseState").textContent.includes("Saved"))'),
      { label: "reopened bridge" });
    const calls = await evalIn(cdp, sessionId, 'chrome.runtime.sendMessage({type:"spore:evm-wallet-call",method:"__calls"})');
    check("reconnecting after missed delivery does not sign old burns", calls.result.some(c => c.method === "eth_requestAccounts") &&
      !calls.result.some(c => c.method === "eth_sendTransaction"));
    const activeBridge = (await cdp.send("Target.getTargets")).targetInfos.find(t => t.url === mock.url + "/bridge");
    const multi = (await cdp.send("Target.attachToTarget", {targetId:activeBridge.targetId, flatten:true})).sessionId;
    await evalIn(cdp, multi, `(() => {
      window.braveCalls = [];
      const provider = {request: async ({method}) => {
        window.braveCalls.push(method);
        if(method === "eth_chainId") return "0x1";
        if(method === "eth_requestAccounts") return ["0x" + "2".repeat(40)];
        throw Error("Unexpected request");
      }};
      window.dispatchEvent(new CustomEvent("eip6963:announceProvider",
        {detail:{info:{name:"Brave Wallet",rdns:"com.brave.wallet"},provider}}));
      return true;
    })()`);
    const pick = await evalIn(cdp, sessionId, 'chrome.runtime.sendMessage({type:"spore:evm-wallet-connect",rdns:""})');
    check("multiple wallets require an explicit choice", !pick.ok && pick.providers?.length === 2);
    await evalIn(cdp, sessionId, 'document.getElementById("findWallets").click();true');
    await waitFor(() => evalIn(cdp, sessionId, 'document.getElementById("providers").options.length === 3 && !document.getElementById("connectWallet").disabled'), {label:"two wallets listed"});
    check("discovery requests no Brave account access", await evalIn(cdp, multi, "window.braveCalls.length === 0"));
    await sleep(4400);
    check("provider choice survives an inbox refresh", await evalIn(cdp, sessionId,
      'document.getElementById("baseState").textContent.includes("Choose a wallet")'));
    await evalIn(cdp, sessionId, 'document.getElementById("providers").value="com.brave.wallet";document.getElementById("connectWallet").click();true');
    await waitFor(() => evalIn(cdp, sessionId, 'document.getElementById("baseState").textContent.includes("Ethereum")'), {label:"selected wallet network"});
    check("selected provider only, Base controls hidden on Ethereum", await evalIn(cdp, sessionId,
      'document.getElementById("burnControls").hidden && document.getElementById("providers").value === "com.brave.wallet"') &&
      await evalIn(cdp, multi, 'window.braveCalls.join(",")==="eth_requestAccounts,eth_chainId"'));
    const missing = await evalIn(cdp, sessionId, 'chrome.runtime.sendMessage({type:"spore:evm-wallet-connect",rdns:"missing.test"})');
    check("absent provider never falls back to another wallet", !missing.ok);
    const failed = checks.filter((c) => !c.ok);
    console.log(`\n${checks.length - failed.length}/${checks.length} checks passed`);
    if (failed.length) throw new Error("E2E checks failed: " + failed.map((f) => f.name).join("; "));
  } finally {
    if (cdp) cdp.close();
    await mock.close();
    try {
      if (process.platform === "win32") {
        execFileSync("taskkill", ["/PID", String(chrome.pid), "/T", "/F"], { stdio: "ignore" });
      } else {
        chrome.kill("SIGKILL");
      }
    } catch {}
    await sleep(500);
    try {
      fs.rmSync(profile, { recursive: true, force: true });
    } catch {}
  }
}

main().catch((e) => {
  console.error("E2E FAILED:", e.message);
  process.exit(1);
});
