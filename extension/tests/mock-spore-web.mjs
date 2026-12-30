// Mock of the `spore web` E2 routes, for tests. Mirrors cmd/spore/main.go:
// Authorization: Bearer <token> when a token is set; /e2/status is read-only;
// /e2/recv drains a queue (like the real daemon advancing its cursor);
// /e2/send takes {to, msg} and returns {txid, session} or {error}.
import http from "node:http";

function fmtDero(atomic) {
  const whole = Math.floor(atomic / 100000);
  const frac = String(atomic % 100000)
    .padStart(5, "0")
    .replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : String(whole);
}

// The mock provider page served at /bridge. It fakes an EIP-6963 wallet so
// the headless E2E can prove the content-script bridge reaches a page-context
// provider without a real extension installed.
const BRIDGE_ADDR = "0x1111111111111111111111111111111111111111";
const BRIDGE_HTML = `<!doctype html>
<html><head><meta charset="utf-8"><title>Spore bridge test page</title></head>
<body><h1>mock wallet page</h1>
<script>
(() => {
  const ADDR = "${BRIDGE_ADDR}";
  const calls = [];
  const provider = {
    request(args) {
      calls.push(args);
      const m = args && args.method;
      if (m === "eth_requestAccounts" || m === "eth_accounts") return Promise.resolve([ADDR]);
      if (m === "eth_chainId") return Promise.resolve("0x2105");
      if (m === "eth_sendTransaction") {
        const data = ((args.params && args.params[0] && args.params[0].data) || "0x").replace(/^0x/, "");
        return Promise.resolve("0x" + data.padEnd(64, "0"));
      }
      if (m === "__calls") return Promise.resolve(calls);
      return Promise.resolve(null);
    },
  };
  window.__mockWalletCalls = calls;
  const info = Object.freeze({
    uuid: "mock-uuid-0001",
    name: "Mock Phantom",
    icon: "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=",
    rdns: "app.phantom",
  });
  function announce() {
    window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: Object.freeze({ info, provider }) }));
  }
  window.addEventListener("eip6963:requestProvider", announce);
  setTimeout(announce, 0);
  setTimeout(announce, 200);
})();
</script></body></html>`;

export function startMockServer({ token = "", canSend = true } = {}) {
  const state = {
    incoming: [],
    sends: [],
    authorized: 0,
    unauthorized: 0,
    statusCalls: 0,
    recvCalls: 0,
    walletStatusCalls: 0,
    wallet: {
      address: "dero1qyhfrd0pgtrwmnec9lzeqv38n4dj3q5zrtqrhqlaxngcucfj5vhnkqq6pn8fq",
      balance: 123456,
      unlocked: 100000,
      height: 7504640,
      sends: [],
    },
  };
  let seq = 0;

  const server = http.createServer((req, res) => {
    const sendJSON = (code, obj) => {
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(obj));
    };
    const authed = !token || req.headers.authorization === `Bearer ${token}`;
    if (req.method === "GET" && (req.url === "/bridge" || req.url === "/bridge/")) {
      // A plain page (no bearer) so the wallet content script can inject into it.
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(BRIDGE_HTML);
      return;
    }
    if (!authed) {
      state.unauthorized++;
      return sendJSON(401, { error: "unauthorized" });
    }
    state.authorized++;

    if (req.method === "GET" && req.url === "/e2/status") {
      state.statusCalls++;
      return sendJSON(200, {
        ok: true,
        e2: true,
        can_send: canSend,
        can_recv: canSend,
        wallet: canSend,
        chain: "dero",
      });
    }
    if (req.method === "GET" && req.url === "/wallet/status") {
      state.walletStatusCalls++;
      return sendJSON(200, {
        ok: true,
        chain: "dero",
        address: state.wallet.address,
        balance: String(state.wallet.balance),
        balance_human: fmtDero(state.wallet.balance),
        unlocked: String(state.wallet.unlocked),
        unlocked_human: fmtDero(state.wallet.unlocked),
        height: state.wallet.height,
        can_send: canSend,
      });
    }
    if (req.method === "POST" && req.url === "/wallet/send") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        let parsed;
        try {
          parsed = JSON.parse(body || "{}");
        } catch {
          return sendJSON(400, { error: "bad json" });
        }
        const to = String(parsed.to || "").trim();
        const amount = String(parsed.amount || "").trim();
        if (!/^dero1[0-9a-z]{40,}$/.test(to)) return sendJSON(200, { error: "invalid address" });
        if (!/^\d+(\.\d{1,5})?$/.test(amount) || Number(amount) <= 0) {
          return sendJSON(200, { error: "invalid amount" });
        }
        const atomic = Math.round(Number(amount) * 100000);
        if (atomic > state.wallet.balance) return sendJSON(200, { error: "insufficient balance" });
        state.wallet.balance -= atomic;
        seq++;
        state.wallet.sends.push({ to, amount });
        return sendJSON(200, { txid: `mockwtx${String(seq).padStart(4, "0")}`, to, amount_human: amount });
      });
      return;
    }
    if (req.method === "GET" && req.url === "/e2/recv") {
      state.recvCalls++;
      const out = state.incoming.splice(0, state.incoming.length);
      return sendJSON(200, out);
    }
    if (req.method === "POST" && req.url === "/e2/send") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        let parsed;
        try {
          parsed = JSON.parse(body || "{}");
        } catch {
          return sendJSON(400, { error: "bad json" });
        }
        if (!parsed.to || !parsed.msg) return sendJSON(200, { error: "to and msg are required" });
        seq++;
        state.sends.push(parsed);
        return sendJSON(200, { txid: `mocktx${String(seq).padStart(4, "0")}`, session: `mocksess${seq}` });
      });
      return;
    }
    return sendJSON(404, { error: "not found" });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        state,
        enqueue(...msgs) {
          state.incoming.push(...msgs);
        },
        close() {
          return new Promise((r) => server.close(r));
        },
      });
    });
  });
}
