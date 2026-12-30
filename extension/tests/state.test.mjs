import { test } from "node:test";
import assert from "node:assert/strict";
import {
  HISTORY_CAP,
  appendHistory,
  cardLine,
  contactNick,
  mergeIncoming,
  resolveRecipient,
  sanitizeContacts,
  shortAddr,
  upsertContact,
} from "../lib/state.js";

test("sanitizeContacts drops blanks, dedupes by address, defaults the nick", () => {
  const out = sanitizeContacts([
    { addr: " dero1alice ", nick: "alice" },
    { addr: "dero1alice", nick: "dup" },
    { addr: "", nick: "nobody" },
    { addr: "dero1verylongaddressabcdefghijkl", nick: "" },
    null,
  ]);
  assert.equal(out.length, 2);
  assert.deepEqual(out[0], { addr: "dero1alice", nick: "alice" });
  assert.equal(out[1].addr, "dero1verylongaddressabcdefghijkl");
  assert.match(out[1].nick, /…/);
});

test("upsertContact puts the newest at the top and replaces an existing address", () => {
  let list = upsertContact([], { nick: "alice", addr: "A1" });
  list = upsertContact(list, { nick: "bob", addr: "B2" });
  assert.deepEqual(list.map((c) => c.nick), ["bob", "alice"]);
  list = upsertContact(list, { nick: "alice2", addr: "A1" });
  assert.deepEqual(list.map((c) => c.nick), ["alice2", "bob"]);
});

test("appendHistory sorts by ts and caps at HISTORY_CAP dropping the oldest", () => {
  const many = [];
  for (let i = 0; i < HISTORY_CAP + 10; i++) {
    many.push({ dir: "in", text: "m" + i, ts: 1000 + i });
  }
  const out = appendHistory([], many);
  assert.equal(out.length, HISTORY_CAP);
  assert.equal(out[0].text, "m10");
  assert.equal(out[out.length - 1].text, "m" + (HISTORY_CAP + 9));
  // entries with empty/non-string text are skipped
  const skip = appendHistory([], [{ dir: "in", text: "" }, { dir: "in", text: 5 }, { dir: "out", text: "ok" }]);
  assert.equal(skip.length, 1);
  assert.equal(skip[0].dir, "out");
});

test("mergeIncoming dedupes by txid (and by text when txid is absent) and marks unread", () => {
  const first = mergeIncoming([], [
    { txid: "tx1", text: "hello" },
    { txid: "tx2", text: "with card", card: { kind: "receipt", summary: "ok" } },
  ], { now: 5000 });
  assert.equal(first.added.length, 2);
  assert.equal(first.history.every((m) => m.dir === "in" && m.unread === true), true);
  assert.equal(first.history[1].card.kind, "receipt");

  // Replaying the same batch (e.g. after a daemon restart replays transfers) adds nothing.
  const second = mergeIncoming(first.history, [
    { txid: "tx1", text: "hello" },
    { txid: "tx3", text: "new" },
  ], { now: 6000 });
  assert.equal(second.added.length, 1);
  assert.equal(second.added[0].text, "new");

  // No txid: same text twice collapses to one.
  const third = mergeIncoming([], [{ text: "no-id" }, { text: "no-id" }], { now: 7000 });
  assert.equal(third.added.length, 1);
});

test("mergeIncoming ignores malformed messages and tolerates non-array input", () => {
  assert.deepEqual(mergeIncoming(null, null).added, []);
  assert.equal(mergeIncoming([], [null, {}, { text: 7 }]).added.length, 0);
});

test("resolveRecipient maps a saved nickname case-insensitively, else passes the raw input", () => {
  const contacts = [{ addr: "ADDR-A", nick: "Alice" }];
  assert.equal(resolveRecipient("alice", contacts), "ADDR-A");
  assert.equal(resolveRecipient("ADDR-A", contacts), "ADDR-A");
  assert.equal(resolveRecipient("someone-else", contacts), "someone-else");
  assert.equal(resolveRecipient("  ", contacts), "");
  assert.equal(contactNick("ADDR-A", contacts), "Alice");
  assert.equal(contactNick("unknown", contacts), "");
});

test("shortAddr and cardLine are display-safe", () => {
  assert.equal(shortAddr("short"), "short");
  assert.equal(shortAddr("dero1qywrzl2mc2juju4ryqassffu47pmevmns909jnrq9jurdpveyvh27qgke8uqz").length, 15);
  assert.equal(cardLine({ kind: "payment", summary: "paid", amount: "5", asset: "DERO" }), "payment · paid · 5 DERO");
  assert.equal(cardLine(null), "");
});
