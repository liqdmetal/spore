// Client for the local `spore web -e2-dir ...` daemon.
//
// The extension holds NO spore keys. It talks to the user's own local spore
// binary over loopback; the daemon holds the ratchet state and wallet RPC
// access. This module is imported by the service worker, the side panel, the
// options page and (for tests) Node.
//
// Wire contract (cmd/spore/main.go):
//   GET  /e2/status      -> { ok, e2, can_send, can_recv, wallet, chain }  (read-only probe)
//   GET  /e2/recv        -> [{ txid, text, card? }]                  (advances cursor!)
//   POST /e2/send        -> { txid, session } | { error }            body { to, msg }
//   GET  /wallet/status  -> { ok, chain, address, balance_human, … } (read-only wallet probe)
//   POST /wallet/send    -> { txid, amount_human, to } | { error }   body { to, amount }
// Every data route requires `Authorization: Bearer <token>` when the daemon
// was started with -token. Wallet routes exist only when the daemon runs with
// -wallet-rpc AND -allow-browser-spend (status.wallet).

export const DEFAULT_BASE_URL = "http://127.0.0.1:19192";

export class SporeError extends Error {
  /**
   * @param {string} message
   * @param {{status?: number, kind?: "auth"|"offline"|"timeout"|"http"|"server"|"network"|"error"}} [meta]
   */
  constructor(message, { status = 0, kind = "error" } = {}) {
    super(message);
    this.name = "SporeError";
    this.status = status;
    this.kind = kind;
  }
}

export function normalizeBaseUrl(input) {
  let s = String(input ?? "").trim();
  if (!s) return DEFAULT_BASE_URL;
  if (!/^https?:\/\//i.test(s)) s = "http://" + s;
  return s.replace(/\/+$/, "");
}

/** Chrome match pattern for a daemon origin, e.g. http://127.0.0.1/* */
export function originPattern(baseUrl) {
  const u = new URL(normalizeBaseUrl(baseUrl));
  return `${u.protocol}//${u.host}/*`;
}

export function isLoopback(baseUrl) {
  let host;
  try {
    host = new URL(normalizeBaseUrl(baseUrl)).hostname.toLowerCase();
  } catch {
    return false;
  }
  return host === "127.0.0.1" || host === "localhost" || host === "[::1]";
}

/** The exact command a user can paste to start the daemon the extension expects. */
export function startCommand({ dir = "~/.spore", store = "https://YOUR-MAILBOX", listen = "127.0.0.1:19192" } = {}) {
  return [
    "spore web -listen " + listen,
    "-e2-dir " + dir,
    "-wallet-rpc http://127.0.0.1:10102",
    "-allow-browser-spend",
    "-store " + store,
  ].join(" ");
}

function describeFetchError(err, base) {
  const msg = String(err?.message || err || "");
  if (
    err?.name === "TypeError" ||
    /failed to fetch|networkerror|fetch failed|econnrefused|connection refused|load failed/i.test(msg)
  ) {
    return new SporeError(
      `Cannot reach spore web at ${base}. Start it on this machine, e.g.: ${startCommand()}`,
      { kind: "offline" }
    );
  }
  if (err?.name === "AbortError" || err?.name === "TimeoutError" || /aborted|timed out/i.test(msg)) {
    return new SporeError(`spore web at ${base} did not answer in time`, { kind: "timeout" });
  }
  return new SporeError(msg || "network error", { kind: "network" });
}

export class SporeClient {
  /**
   * @param {{baseUrl?: string, token?: string, fetchImpl?: typeof fetch}} [opts]
   */
  constructor({ baseUrl = DEFAULT_BASE_URL, token = "", fetchImpl } = {}) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.token = String(token || "");
    this._fetch = fetchImpl || ((...a) => globalThis.fetch(...a));
  }

  headers() {
    const h = { "Content-Type": "application/json" };
    if (this.token) h.Authorization = "Bearer " + this.token;
    return h;
  }

  async request(method, path, body, { timeoutMs = 75000 } = {}) {
    const url = this.baseUrl + path;
    const init = { method, headers: this.headers(), cache: "no-store" };
    if (body !== undefined) init.body = JSON.stringify(body);
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    init.signal = ctl.signal;

    let res;
    try {
      res = await this._fetch(url, init);
    } catch (e) {
      throw describeFetchError(e, this.baseUrl);
    } finally {
      clearTimeout(timer);
    }

    let text = "";
    try {
      text = await res.text();
    } catch {
      text = "";
    }
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }

    if (res.status === 401) {
      throw new SporeError("spore web refused the token — check Settings (it must match -token on the daemon)", {
        status: 401,
        kind: "auth",
      });
    }
    if (!res.ok) {
      const msg = (data && typeof data === "object" && data.error) || text.slice(0, 200) || `HTTP ${res.status}`;
      throw new SporeError(String(msg), { status: res.status, kind: "http" });
    }
    if (data && typeof data === "object" && !Array.isArray(data) && data.error) {
      throw new SporeError(String(data.error), { status: res.status, kind: "server" });
    }
    return data;
  }

  /** Non-destructive readiness probe. Never drains mail. */
  async status() {
    return this.request("GET", "/e2/status", undefined, { timeoutMs: 8000 });
  }

  /** One inbox scan. NOTE: the daemon advances its persisted cursor; every message returned is consumed. */
  async recv({ timeoutMs = 70000 } = {}) {
    const r = await this.request("GET", "/e2/recv", undefined, { timeoutMs });
    return Array.isArray(r) ? r : [];
  }

  /** Send one forward-private message to an address or saved contact nickname. */
  async send(to, msg) {
    const r = await this.request("POST", "/e2/send", { to, msg }, { timeoutMs: 95000 });
    return r || {};
  }

  /** Read-only wallet probe (address, balance). Never spends, never moves the recv cursor. */
  async walletStatus({ timeoutMs = 12000 } = {}) {
    return this.request("GET", "/wallet/status", undefined, { timeoutMs });
  }

  /** Send a plain DERO payment from the daemon's local wallet. `amount` is a whole-unit decimal string ("1.25"). */
  async walletSend(to, amount) {
    const r = await this.request("POST", "/wallet/send", { to, amount }, { timeoutMs: 95000 });
    return r || {};
  }
}

/** Human sentence for a /e2/status payload (or the error that replaced it). */
export function describeStatus(status) {
  if (!status) return { ok: false, label: "offline", detail: "spore web is not reachable" };
  if (!status.e2) {
    return {
      ok: false,
      label: "E2 off",
      detail: "spore web is running without -e2-dir. Restart it: " + startCommand(),
    };
  }
  if (!status.can_send || !status.can_recv) {
    return {
      ok: false,
      label: "send off",
      detail: "E2 is loaded but the browser routes are gated. Add -wallet-rpc and -allow-browser-spend: " + startCommand(),
    };
  }
  return { ok: true, label: "connected", detail: `spore web · chain ${status.chain || "dero"}` };
}
