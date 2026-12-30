// Shared helpers for the extension E2E tests (headless Chromium + CDP).
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function waitFor(fn, { timeout = 15000, interval = 150, label = "condition" } = {}) {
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

export function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

export async function httpJSON(url, headers = {}) {
  const res = await fetch(url, { headers });
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = null;
  }
  return { status: res.status, data, text };
}

export function playwrightChromium() {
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

export function findChromium() {
  const candidates = [
    process.env.CHROME_PATH,
    process.env.CHROMIUM_PATH,
    playwrightChromium(),
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("No Chromium binary found; set CHROME_PATH (branded Chrome 137+ refuses --load-extension)");
}

export class CDP {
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
  async eval(sessionId, expression, { awaitPromise = true } = {}) {
    const r = await this.send(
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
  close() {
    try {
      this.ws.close();
    } catch {}
  }
}

/** Launch headless Chromium with remote debugging; returns {child, port, profile}. */
export async function launchChromium({ args = [] } = {}) {
  const chromePath = findChromium();
  const port = await freePort();
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "spore-ext-e2e-"));
  const child = spawn(
    chromePath,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "--enable-unsafe-extension-debugging",
      ...args,
      `--user-data-dir=${profile}`,
      `--remote-debugging-port=${port}`,
      "about:blank",
    ],
    { stdio: "ignore", windowsHide: true }
  );
  const version = await waitFor(
    async () => {
      try {
        const r = await httpJSON(`http://127.0.0.1:${port}/json/version`);
        return r.status === 200 ? r.data : null;
      } catch {
        return null;
      }
    },
    { timeout: 20000, label: "DevTools endpoint" }
  );
  return { child, port, profile, wsUrl: version.webSocketDebuggerUrl, chromePath };
}

export async function killChromium(child) {
  try {
    if (process.platform === "win32") {
      execFileSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      child.kill("SIGKILL");
    }
  } catch {}
  await sleep(300);
}

/** Load the unpacked extension and return {cdp, extId, browser}. */
export async function loadExtension({ child, port, wsUrl }, extDir) {
  const cdp = new CDP(wsUrl);
  await cdp.open();
  const loaded = await cdp.send("Extensions.loadUnpacked", {
    path: process.platform === "win32" ? extDir.replace(/\//g, "\\") : extDir,
  });
  return { cdp, extId: loaded.id };
}

/** Open a chrome-extension:// page and wait for its DOM. */
export async function openExtensionPage(cdp, extId, page, readyExpr) {
  const url = `chrome-extension://${extId}/${page}`;
  const { targetId } = await cdp.send("Target.createTarget", { url });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  await cdp.send("Runtime.enable", {}, sessionId);
  await cdp.send("Page.enable", {}, sessionId);
  await waitFor(() => cdp.eval(sessionId, `document.readyState === "complete" && !!(${readyExpr})`), {
    label: page + " ready",
  });
  return { targetId, sessionId, url };
}
