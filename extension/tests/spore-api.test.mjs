import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  DEFAULT_BASE_URL,
  SporeClient,
  SporeError,
  describeStatus,
  isLoopback,
  normalizeBaseUrl,
  originPattern,
  startCommand,
} from "../lib/spore-api.js";
import { startMockServer } from "./mock-spore-web.mjs";

test("normalizeBaseUrl fills scheme, trims trailing slashes, defaults empty", () => {
  assert.equal(normalizeBaseUrl(""), DEFAULT_BASE_URL);
  assert.equal(normalizeBaseUrl("127.0.0.1:19192"), "http://127.0.0.1:19192");
  assert.equal(normalizeBaseUrl("http://127.0.0.1:19192/"), "http://127.0.0.1:19192");
  assert.equal(normalizeBaseUrl("https://daemon.lan:8443//"), "https://daemon.lan:8443");
});

test("originPattern / isLoopback", () => {
  assert.equal(originPattern("127.0.0.1:19192"), "http://127.0.0.1:19192/*");
  assert.equal(originPattern("https://daemon.lan:8443"), "https://daemon.lan:8443/*");
  assert.equal(isLoopback("http://127.0.0.1:19192"), true);
  assert.equal(isLoopback("http://localhost:19192"), true);
  assert.equal(isLoopback("http://192.168.1.50:19192"), false);
  assert.equal(isLoopback("not a url"), false);
});

test("status() is read-only: it does not call /e2/recv and requires the bearer token", async () => {
  const mock = await startMockServer({ token: "s3cret" });
  try {
    const client = new SporeClient({ baseUrl: mock.url, token: "s3cret" });
    const st = await client.status();
    assert.equal(st.ok, true);
    assert.equal(st.e2, true);
    assert.equal(st.can_send, true);
    assert.equal(st.chain, "dero");
    assert.equal(mock.state.statusCalls, 1);
    assert.equal(mock.state.recvCalls, 0, "status must never drain mail via /e2/recv");

    const bad = new SporeClient({ baseUrl: mock.url, token: "wrong" });
    await assert.rejects(() => bad.status(), (e) => {
      assert.ok(e instanceof SporeError);
      assert.equal(e.status, 401);
      assert.equal(e.kind, "auth");
      return true;
    });
    assert.equal(mock.state.unauthorized, 1);
  } finally {
    await mock.close();
  }
});

test("send() posts {to,msg} with auth header and returns txid/session; recv() drains the queue", async () => {
  const mock = await startMockServer({ token: "t0k" });
  try {
    const client = new SporeClient({ baseUrl: mock.url, token: "t0k" });
    const r = await client.send("alice", "hello bob");
    assert.match(r.txid, /^mocktx/);
    assert.match(r.session, /^mocksess/);
    assert.deepEqual(mock.state.sends, [{ to: "alice", msg: "hello bob" }]);

    mock.enqueue({ txid: "txA", text: "first" });
    mock.enqueue({ txid: "txB", text: "second", card: { kind: "receipt", summary: "paid" } });
    const msgs = await client.recv();
    assert.equal(msgs.length, 2);
    assert.equal(msgs[0].text, "first");
    assert.equal(msgs[1].card.kind, "receipt");
    const again = await client.recv();
    assert.deepEqual(again, []);
  } finally {
    await mock.close();
  }
});

test("server-side {error} in a 200 response becomes a server error", async () => {
  const mock = await startMockServer();
  try {
    const client = new SporeClient({ baseUrl: mock.url });
    // Missing to/msg: the mock mirrors the daemon's {"error": ...} in a 200.
    await assert.rejects(() => client.send("", "x"), (e) => {
      assert.equal(e.kind, "server");
      assert.match(e.message, /to and msg/);
      return true;
    });
  } finally {
    await mock.close();
  }
});

test("unreachable daemon yields kind=offline with the start command in the message", async () => {
  // Grab a free port and close it so the connection is refused.
  const srv = http.createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  await new Promise((r) => srv.close(r));
  const client = new SporeClient({ baseUrl: `http://127.0.0.1:${port}` });
  await assert.rejects(() => client.status(), (e) => {
    assert.equal(e.kind, "offline");
    assert.match(e.message, /Cannot reach spore web/);
    assert.match(e.message, /spore web -listen/);
    return true;
  });
});

test("a hung daemon times out with kind=timeout", async () => {
  const srv = http.createServer(() => {
    // never respond
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  try {
    const client = new SporeClient({ baseUrl: `http://127.0.0.1:${port}` });
    await assert.rejects(() => client.request("GET", "/e2/status", undefined, { timeoutMs: 60 }), (e) => {
      assert.equal(e.kind, "timeout");
      return true;
    });
  } finally {
    await new Promise((r) => {
      srv.closeAllConnections?.();
      srv.close(r);
    });
  }
});

test("describeStatus maps every daemon state to a user-facing label", () => {
  assert.equal(describeStatus({ ok: true, e2: true, can_send: true, can_recv: true, chain: "dero" }).ok, true);

  const off = describeStatus({ ok: true, e2: false, can_send: false, can_recv: false, chain: "" });
  assert.equal(off.ok, false);
  assert.equal(off.label, "E2 off");
  assert.match(off.detail, /-e2-dir/);

  const gated = describeStatus({ ok: true, e2: true, can_send: false, can_recv: false, chain: "dero" });
  assert.equal(gated.ok, false);
  assert.equal(gated.label, "send off");
  assert.match(gated.detail, /-allow-browser-spend/);
  assert.match(gated.detail, /-wallet-rpc/);
});

test("startCommand contains every required daemon flag", () => {
  const cmd = startCommand();
  for (const flag of ["spore web", "-listen", "-e2-dir", "-wallet-rpc", "-allow-browser-spend", "-store"]) {
    assert.ok(cmd.includes(flag), `startCommand missing ${flag}: ${cmd}`);
  }
});

test("walletStatus()/walletSend() use the wallet routes with auth; status exposes wallet flag", async () => {
  const mock = await startMockServer({ token: "wt" });
  try {
    const client = new SporeClient({ baseUrl: mock.url, token: "wt" });
    const st = await client.status();
    assert.equal(st.wallet, true);

    const w = await client.walletStatus();
    assert.equal(w.ok, true);
    assert.equal(w.balance_human, "1.23456");
    assert.equal(w.unlocked_human, "1");
    assert.equal(mock.state.recvCalls, 0, "wallet probe must not drain mail");

    const r = await client.walletSend(w.address, "0.5");
    assert.match(r.txid, /^mockwtx/);
    assert.equal(r.amount_human, "0.5");
    assert.deepEqual(mock.state.wallet.sends, [{ to: w.address, amount: "0.5" }]);

    const w2 = await client.walletStatus();
    assert.equal(w2.balance_human, "0.73456");

    await assert.rejects(() => client.walletSend(w.address, "0"), (e) => {
      assert.equal(e.kind, "server");
      assert.match(e.message, /invalid amount/);
      return true;
    });
    await assert.rejects(() => client.walletSend("nope", "1"), (e) => {
      assert.equal(e.kind, "server");
      assert.match(e.message, /invalid address/);
      return true;
    });

    const bad = new SporeClient({ baseUrl: mock.url, token: "wrong" });
    await assert.rejects(() => bad.walletStatus(), (e) => e.kind === "auth" && e.status === 401);
  } finally {
    await mock.close();
  }
});

test("describeStatus still maps when the wallet flag is absent (older daemon)", () => {
  const d = describeStatus({ ok: true, e2: true, can_send: true, can_recv: true, chain: "dero" });
  assert.equal(d.ok, true);
  assert.equal(d.label, "connected");
});
