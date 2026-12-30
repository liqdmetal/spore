// Mock of the `spore web` E2 routes, for tests. Mirrors cmd/spore/main.go:
// Authorization: Bearer <token> when a token is set; /e2/status is read-only;
// /e2/recv drains a queue (like the real daemon advancing its cursor);
// /e2/send takes {to, msg} and returns {txid, session} or {error}.
import http from "node:http";

export function startMockServer({ token = "", canSend = true } = {}) {
  const state = {
    incoming: [],
    sends: [],
    authorized: 0,
    unauthorized: 0,
    statusCalls: 0,
    recvCalls: 0,
  };
  let seq = 0;

  const server = http.createServer((req, res) => {
    const sendJSON = (code, obj) => {
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(obj));
    };
    const authed = !token || req.headers.authorization === `Bearer ${token}`;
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
        chain: "dero",
      });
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
