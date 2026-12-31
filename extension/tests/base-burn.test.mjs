import { test } from "node:test";
import assert from "node:assert/strict";
import { burnSlot, MAILBOX, slotKey } from "../lib/base-burn.js";

const address = "0x" + "1".repeat(40);
const msg = { dir: "in", txid: "0x" + "a".repeat(64), base_slot: { recipient: address, sequence: "17" } };
const word = s => s.padStart(64, "0");
const args = word(address.slice(2)) + word("11");
const hash = "0x" + "b".repeat(64);
function fixture(overrides = {}) {
  let state, sends = 0;
  const rpc = async (method, params) => {
    if (method === "eth_sendTransaction") {
      sends++;
      assert.deepEqual(params, [{ from: address, to: MAILBOX, value: "0x0",
        chainId: "0x2105", data: "0x9dc29fac" + args }]);
      assert.equal(state.locked, true);
      return hash;
    }
    if (method in overrides) return overrides[method];
    if (method === "eth_accounts") return [address];
    if (method === "eth_chainId") return "0x2105";
    if (method === "eth_getTransactionReceipt") {
      if (params[0] === hash) return { status: "0x1", from: address, to: MAILBOX, transactionHash: hash };
      return { transactionHash: msg.txid, status: "0x1", blockNumber: "0x10", logs: [{
        address: MAILBOX, topics: ["0x51a7f6a82d8059682354c3625e8a1c02beff14587acfc4a9ed4538d0d687d22e",
          "0x" + word(address.slice(2)), "0x" + word("2"), "0x" + word("11")],
      }] };
    }
    if (method === "eth_getTransactionByHash") return { hash, input: "0x9dc29fac" + args, value: "0x0" };
    assert.equal(method, "eth_call");
    assert.equal(params[0].data, "0x014c2add" + args);
    return header + (sends ? word("0") : word("1") + word("0"));
  };
  return { run: prior => burnSlot(msg, { address }, rpc, s => state = s, prior, true),
    sends: () => sends, state: () => state };
}
const header = "0x" + word("2") + word("10") + word("60");
test("slot identifiers never round through JS numbers", () => {
  for (const sequence of ["-1", "01", 1, "18446744073709551616"])
    assert.equal(slotKey({ ...msg, base_slot: { recipient: address, sequence } }), "");
  assert.ok(slotKey({ ...msg, base_slot: { recipient: address, sequence: "18446744073709551615" } }));
});
test("burn is locked before approval and verified once", async () => {
  const f = fixture();
  await f.run();
  assert.equal(f.state().verified, true);
  await f.run(f.state());
  assert.equal(f.sends(), 1);
});
test("wrong network, account, delivery or malformed slot cannot prompt", async () => {
  for (const bad of [{eth_chainId:"0x1"}, {eth_accounts:[]}, {eth_getTransactionReceipt:null},
    {eth_call:header + word("1")}]) {
    const f = fixture(bad);
    await assert.rejects(f.run());
    assert.equal(f.sends(), 0);
  }
});
test("empty slot and uncertain approval never resubmit", async () => {
  const empty = fixture({eth_call:header + word("0")});
  await empty.run();
  assert.equal(empty.sends(), 0);
  const pending = fixture();
  await pending.run({locked:true});
  assert.equal(pending.sends(), 0);
});
test("successful receipt for different calldata cannot verify", async () => {
  const f = fixture({eth_getTransactionByHash:{hash, input:"0x", value:"0x0"}});
  await assert.rejects(f.run(), /mismatch/);
  assert.equal(f.state().verified, undefined);
});
