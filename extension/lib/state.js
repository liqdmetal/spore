// Pure state helpers for the Spore extension (no DOM, no chrome.*), tested in Node.

export const HISTORY_CAP = 500;
export const CONTACTS_CAP = 200;

let idSeq = 0;

export function newId(prefix = "m") {
  idSeq += 1;
  const rnd = Math.floor(Math.random() * 0xffffffff)
    .toString(16)
    .padStart(8, "0");
  return `${prefix}-${Date.now().toString(36)}-${idSeq.toString(36)}-${rnd}`;
}

export function sanitizeContacts(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const c of list) {
    const addr = String(c?.addr ?? "").trim();
    const nick = String(c?.nick ?? "").trim();
    if (!addr || seen.has(addr)) continue;
    seen.add(addr);
    out.push({ addr, nick: nick || shortAddr(addr) });
    if (out.length >= CONTACTS_CAP) break;
  }
  return out;
}

export function upsertContact(list, { nick = "", addr = "" } = {}) {
  const clean = String(addr).trim();
  if (!clean) return sanitizeContacts(list);
  const rest = sanitizeContacts(list).filter((c) => c.addr !== clean);
  rest.unshift({ addr: clean, nick: String(nick).trim() || shortAddr(clean) });
  return rest.slice(0, CONTACTS_CAP);
}

export function linkifyMsg(m) {
  if (!m || typeof m.text !== "string") return null;
  return {
    txid: String(m.txid || ""),
    text: m.text,
    card: m.card && typeof m.card === "object" && m.card.kind ? m.card : null,
  };
}

function incomingKey(m) {
  const txid = String(m?.txid || "");
  const slot = m.base_slot ? ":" + m.base_slot.sequence : "";
  return txid ? "tx:" + txid + slot : "t:" + String(m?.text || "");
}

/** Append entries, newest last, capped at `cap` (oldest dropped). */
export function appendHistory(history, entries, { cap = HISTORY_CAP } = {}) {
  const list = Array.isArray(history) ? history.slice() : [];
  const incoming = Array.isArray(entries) ? entries : [entries];
  for (const e of incoming) {
    if (!e || typeof e.text !== "string" || !e.text) continue;
    list.push({
      id: e.id || newId(e.dir === "out" ? "o" : "i"),
      dir: e.dir === "out" ? "out" : "in",
      peer: String(e.peer || ""),
      text: e.text,
      txid: String(e.txid || ""),
      ...(e.base_slot && { base_slot: e.base_slot }),
      via: e.via === "evm" ? "evm" : "",
      session: String(e.session || ""),
      card: e.card && e.card.kind ? e.card : null,
      ts: Number.isFinite(e.ts) ? e.ts : Date.now(),
      unread: !!e.unread,
    });
  }
  list.sort((a, b) => a.ts - b.ts);
  if (list.length > cap) list.splice(0, list.length - cap);
  return list;
}

/**
 * Merge one /e2/recv batch into history. Dedupe key is the txid (the daemon's
 * dedupe unit); a message without a txid falls back to its text so a repeated
 * batch can never double-render the same line.
 */
export function mergeIncoming(history, incoming, { now = Date.now(), cap = HISTORY_CAP } = {}) {
  const list = Array.isArray(history) ? history.slice() : [];
  const seen = new Set(list.filter((e) => e.dir === "in").map((e) => incomingKey(e)));
  const added = [];
  for (const m of Array.isArray(incoming) ? incoming : []) {
    const entry = linkifyMsg(m);
    if (!entry) continue;
    if (m.base_slot) entry.base_slot = m.base_slot;
    const key = incomingKey(entry);
    if (seen.has(key)) continue;
    seen.add(key);
    added.push({
      id: newId("i"),
      dir: "in",
      peer: "",
      text: entry.text,
      txid: entry.txid,
      ...(entry.base_slot && { base_slot: entry.base_slot, via: "evm" }),
      session: "",
      card: entry.card,
      ts: now,
      unread: true,
    });
  }
  return { history: appendHistory(list, added, { cap }), added };
}

export function shortAddr(addr) {
  const s = String(addr || "");
  if (s.length <= 16) return s;
  return s.slice(0, 8) + "…" + s.slice(-6);
}

export function fmtTime(ts) {
  const d = new Date(ts || Date.now());
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

export function cardLine(card) {
  if (!card || !card.kind) return "";
  const parts = [String(card.kind)];
  if (card.summary) parts.push(String(card.summary));
  if (card.amount) parts.push(`${card.amount} ${card.asset || ""}`.trim());
  return parts.join(" · ");
}

/** Resolve a typed recipient against saved contacts (nick -> addr), else pass through. */
export function resolveRecipient(input, contacts) {
  const s = String(input || "").trim();
  if (!s) return "";
  const hit = sanitizeContacts(contacts).find(
    (c) => c.nick.toLowerCase() === s.toLowerCase() || c.addr === s
  );
  return hit ? hit.addr : s;
}

export function contactNick(addr, contacts) {
  const hit = sanitizeContacts(contacts).find((c) => c.addr === addr);
  return hit ? hit.nick : "";
}
