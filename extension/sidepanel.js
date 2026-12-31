// Side panel UI. All wire calls go through the background service worker so
// there is exactly one consumer of /e2/recv (the daemon advances its cursor).

import { describeStatus, startCommand } from "./lib/spore-api.js";
import { slotKey } from "./lib/base-burn.js";
import {
  contactNick,
  fmtTime,
  resolveRecipient,
  sanitizeContacts,
  shortAddr,
} from "./lib/state.js";

const $ = (id) => document.getElementById(id);

/** @type {Array<object>} */
let history = [];
const burns = new Map();
let autoBurn = false;
let evmWallet = null;
/** @type {Array<{addr: string, nick: string}>} */
let contacts = [];
let sending = false;
/** @type {any} */
let lastStatus = null;
/** @type {string | null} */
let lastError = null;
/** @type {any} */
let wallet = null;
let walletBusy = false;
let lastWalletFetch = 0;
/** @type {chrome.runtime.Port | null} */
let port = null;
let reconnectTimer = null;

// ---------- header / banner ----------

function setChip(kind, label, title) {
  const chip = $("conn");
  chip.className = "chip chip-" + kind;
  chip.title = title || "";
  $("connLabel").textContent = label;
}

function showBanner(text, { error = false } = {}) {
  const b = $("banner");
  b.hidden = false;
  b.classList.toggle("error", !!error);
  $("bannerText").textContent = text;
}

function hideBanner() {
  $("banner").hidden = true;
}

function showProviders(providers) {
  const select = $("providers");
  const selected = select.value || evmWallet?.rdns;
  select.replaceChildren(new Option("Choose wallet", ""));
  for (const p of providers) {
    if (p.rdns) select.add(new Option(String(p.name || p.rdns).slice(0, 50), p.rdns));
  }
  if (providers.some(p => p.rdns === selected)) select.value = selected;
  else if (providers.length === 1) select.selectedIndex = 1;
}

let walletNotice = "";
async function renderBase() {
  $("deroHint").hidden = lastStatus?.chain !== "dero" || !!lastStatus.wallet;
  $("baseTools").hidden = lastStatus?.chain !== "evm";
  $("switchBase").hidden = lastStatus?.chain_id !== 8453 || !evmWallet?.address || evmWallet.chainId === 8453;
  $("burnControls").hidden = !!evmWallet && evmWallet.chainId !== 8453;
  $("panelAutoBurn").checked = autoBurn;
  if ($("baseTools").hidden || $("connectWallet").disabled) return;
  const state = $("baseState");
  if (walletNotice) {
    state.textContent = walletNotice;
    return;
  }
  if (!evmWallet?.address) {
    state.textContent = "Wallet disconnected";
    return;
  }
  const r = await chrome.runtime.sendMessage({type: "spore:evm-wallet-state"}).catch(() => null);
  if (!walletNotice && !$("connectWallet").disabled && evmWallet?.address) {
    if (r?.providers?.length) showProviders(r.providers);
    state.textContent = !r?.bridgeTabs ? "Bridge closed" :
      "Saved " + shortAddr(evmWallet.address) + " · " + evmWallet.chainName;
  }
}

function applyConn() {
  renderBase();
  renderWallet();
  if (lastError) {
    setChip("off", "offline", lastError);
    showBanner(lastError, { error: true });
    return;
  }
  if (lastStatus) {
    const d = describeStatus(lastStatus);
    if (d.ok) {
      setChip("ok", "connected", d.detail);
      hideBanner();
    } else {
      const label = lastStatus.e2 ? "send off" : "E2 off";
      setChip("warn", label, d.detail);
      showBanner(d.detail);
    }
    return;
  }
  setChip("off", "checking…", "Checking your local spore web daemon");
}

// ---------- DERO wallet strip (balance + plain payment via the daemon) ----------

function showWalletMsg(text, kind) {
  const el = $("walletMsg");
  if (!text) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  el.hidden = false;
  el.className = "wallet-msg" + (kind ? " " + kind : "");
  el.textContent = text;
}

function renderWallet() {
  const strip = $("walletStrip");
  const enabled = !!(lastStatus && lastStatus.wallet);
  if (!enabled || !wallet) {
    strip.hidden = true;
    return;
  }
  strip.hidden = false;
  $("walletBal").textContent = wallet.balance_human ?? "0";
  $("walletBal").title = `${wallet.balance_human ?? "0"} DERO total, ${wallet.unlocked_human ?? "?"} unlocked`;
  $("walletAddr").textContent = wallet.address || "";
}

async function refreshWallet(force = false) {
  if (!lastStatus || !lastStatus.wallet) {
    renderWallet();
    return;
  }
  if (!force && Date.now() - lastWalletFetch < 8000) return;
  lastWalletFetch = Date.now();
  let r;
  try {
    r = await chrome.runtime.sendMessage({ type: "spore:wallet-status" });
  } catch (e) {
    r = { ok: false, error: String(e?.message || e) };
  }
  if (r && r.ok && r.wallet) {
    wallet = r.wallet;
    renderWallet();
  } else if (!wallet) {
    $("walletStrip").hidden = true;
  }
}

function updateWalletSendBtn() {
  $("walletSendBtn").disabled = walletBusy || !$("walletTo").value.trim() || !$("walletAmt").value.trim();
}

async function doWalletSend(ev) {
  ev.preventDefault();
  if (walletBusy) return;
  const to = $("walletTo").value.trim();
  const amount = $("walletAmt").value.trim();
  if (!to || !amount) return;
  walletBusy = true;
  updateWalletSendBtn();
  showWalletMsg("sending…", "");
  let r;
  try {
    r = await chrome.runtime.sendMessage({ type: "spore:wallet-send", to, amount });
  } catch (e) {
    r = { ok: false, error: String(e?.message || e) };
  }
  walletBusy = false;
  if (r && r.ok) {
    $("walletTo").value = "";
    $("walletAmt").value = "";
    showWalletMsg(`sent ${r.amount_human || amount} DERO · tx ${shortAddr(r.txid || "")}`, "ok");
    await refreshWallet(true);
  } else {
    showWalletMsg((r && r.error) || "send failed", "err");
  }
  updateWalletSendBtn();
}

// ---------- rendering ----------

function renderMessage(m) {
  const wrap = document.createElement("article");
  wrap.className = "msg " + (m.dir === "out" ? "out" : "in");
  wrap.dataset.id = m.id || "";

  const meta = document.createElement("div");
  meta.className = "meta";
  const who = document.createElement("span");
  who.className = "who";
  if (m.dir === "out") {
    who.textContent = "you → " + (contactNick(m.peer, contacts) || shortAddr(m.peer));
  } else {
    who.textContent = "received";
  }
  const time = document.createElement("span");
  time.className = "t";
  time.textContent = fmtTime(m.ts);
  meta.append(who, time);
  wrap.appendChild(meta);

  if (m.card && m.card.kind) {
    // Typed envelope: render the structured card, never the raw JSON text.
    const card = document.createElement("div");
    card.className = "card";
    const kind = document.createElement("span");
    kind.className = "kind";
    kind.textContent = String(m.card.kind);
    const summ = document.createElement("span");
    const bits = [];
    if (m.card.summary) bits.push(String(m.card.summary));
    if (m.card.amount) bits.push(`${m.card.amount} ${m.card.asset || ""}`.trim());
    summ.textContent = bits.join(" · ");
    card.append(kind, summ);
    wrap.appendChild(card);
  } else {
    const bubble = document.createElement("div");
    bubble.className = "bubble";
    bubble.textContent = m.text;
    wrap.appendChild(bubble);
  }

  if (m.txid) {
    const tx = document.createElement("div");
    tx.className = "tx";
    tx.textContent = (m.via === "evm" ? "evm tx " : "tx ") + shortAddr(m.txid);
    tx.title = m.txid;
    wrap.appendChild(tx);
  }
  const key = slotKey(m);
  if (key) {
    const state = burns.get(key);
    const label = document.createElement("div");
    label.className = "tx burn-status";
    const recipient = m.base_slot.recipient;
    const matches = evmWallet?.address?.toLowerCase() === recipient.toLowerCase();
    label.textContent = state?.status || "Base slot " + m.base_slot.sequence + " · no burn requested";
    if (state?.txid) {
      const receipt = document.createElement("a");
      receipt.href = "https://basescan.org/tx/" + state.txid;
      receipt.target = "_blank";
      receipt.rel = "noreferrer";
      receipt.textContent = " · " + shortAddr(state.txid);
      label.appendChild(receipt);
    }
    wrap.appendChild(label);
    if (!state?.verified && state?.status !== "Slot empty") {
      const detail = document.createElement("div");
      detail.className = "burn-detail";
      detail.textContent = "Auto-burn " + (autoBurn ? "on for new messages" : "off") + " · " +
        (matches ? "Saved wallet " + shortAddr(recipient) : "Connect " + shortAddr(recipient) + " on Base in Settings");
      wrap.appendChild(detail);
      const action = document.createElement("button");
      action.className = "mini-btn";
      action.textContent = state?.locked ? "Check burn" : "Burn slot · Base gas";
      action.onclick = () => chrome.runtime.sendMessage({ type: "spore:burn", id: m.id });
      wrap.appendChild(action);
    }
  }
  return wrap;
}

function renderThread() {
  const t = $("thread");
  t.textContent = "";
  for (const m of history) t.appendChild(renderMessage(m));
  $("onboarding").hidden = history.length > 0;
  if (history.length) t.scrollTop = t.scrollHeight;
}

function renderContacts() {
  const dl = $("contactList");
  dl.textContent = "";
  for (const c of contacts) {
    const o = document.createElement("option");
    o.value = c.addr;
    o.label = c.nick;
    dl.appendChild(o);
  }
}

function autosize() {
  const el = $("msg");
  el.style.height = "auto";
  el.style.height = Math.min(el.scrollHeight, 120) + "px";
}

function updateSendBtn() {
  $("send").disabled = sending || !$("to").value.trim() || !$("msg").value.trim();
}

// ---------- actions ----------

async function doSend() {
  if (sending) return;
  const rawTo = $("to").value.trim();
  const to = resolveRecipient(rawTo, contacts);
  const msg = $("msg").value;
  if (!to || !msg.trim()) return;
  sending = true;
  updateSendBtn();
  let r;
  try {
    r = await chrome.runtime.sendMessage({ type: "spore:send", to, msg });
  } catch (e) {
    r = { ok: false, error: String(e?.message || e) };
  }
  sending = false;
  if (r && r.ok) {
    $("msg").value = "";
    lastError = null;
    applyConn();
  } else {
    lastError = (r && r.error) || "send failed";
    applyConn();
  }
  autosize();
  updateSendBtn();
}

async function markRead() {
  try {
    await chrome.runtime.sendMessage({ type: "spore:mark-read" });
  } catch {}
}

async function refreshStatus() {
  let r;
  try {
    r = await chrome.runtime.sendMessage({ type: "spore:status" });
  } catch (e) {
    r = { ok: false, error: "background worker unavailable: " + (e?.message || e) };
  }
  if (r && r.ok) {
    lastStatus = r.status;
    lastError = null;
  } else {
    lastStatus = null;
    lastError = (r && r.error) || "spore web is not reachable";
  }
  applyConn();
  refreshWallet();
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      const old = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => (btn.textContent = old), 1200);
    }
  } catch {
    // Clipboard can be unavailable in a side panel without focus; the code
    // blocks are selectable, so the user can still copy by hand.
  }
}

// ---------- port & lifecycle ----------

function connectPort() {
  clearTimeout(reconnectTimer);
  try {
    port = chrome.runtime.connect({ name: "spore-panel" });
  } catch {
    port = null;
    return;
  }
  port.onMessage.addListener((m) => {
    if (!m) return;
    if (m.type === "status") {
      if (m.ok) {
        lastStatus = m.status;
        lastError = null;
      } else {
        lastStatus = null;
        lastError = m.error || "spore web is not reachable";
      }
      applyConn();
    } else if (m.type === "tick") {
      if (m.ok) {
        lastError = null;
        if (!lastStatus) refreshStatus();
        else {
          applyConn();
          refreshWallet();
        }
      } else {
        lastStatus = null;
        lastError = m.error || "spore web is not reachable";
        applyConn();
      }
    }
  });
  port.onDisconnect.addListener(() => {
    port = null;
    lastStatus = null;
    lastError = "reconnecting to the background worker…";
    applyConn();
    reconnectTimer = setTimeout(() => {
      if (!port) connectPort();
    }, 2500);
  });
}

function bind() {
  $("panelAutoBurn").onchange = e => chrome.storage.local.set({ autoBurn: e.target.checked });
  $("findWallets").onclick = () => connectWallet(true);
  $("switchBase").onclick = async () => {
    const button = $("switchBase");
    button.disabled = true;
    try {
      const r = await chrome.runtime.sendMessage({type: "spore:switch-base"});
      if (!r?.ok) throw Error(r?.error || "Could not verify Base. Reconnect your wallet.");
      evmWallet = r.wallet;
      walletNotice = "";
      lastError = null;
      applyConn();
    } catch (err) {
      walletNotice = err.message;
      renderBase();
    } finally {
      button.disabled = false;
    }
  };
  $("connectWallet").onclick = () => connectWallet(false);
  async function connectWallet(discover) {
    walletNotice = "";
    const button = $("connectWallet");
    $("findWallets").disabled = true;
    button.disabled = true;
    $("baseState").textContent = "Connecting…";
    try {
      const r = await chrome.runtime.sendMessage({type: "spore:evm-wallet-connect", open: true, discover, rdns: $("providers").value});
      if (r?.providers) showProviders(r.providers);
      if (!r?.ok) throw Error(r?.error || "Check your wallet and retry");
      evmWallet = r.wallet;
      button.disabled = false;
      await renderBase();
    } catch (err) {
      walletNotice = err.message;
      $("baseState").textContent = walletNotice;
    } finally {
      button.disabled = false;
      $("findWallets").disabled = false;
    }
  }
  $("composer").addEventListener("submit", (ev) => {
    ev.preventDefault();
    doSend();
  });
  $("msg").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) {
      ev.preventDefault();
      doSend();
    }
  });
  $("msg").addEventListener("input", () => {
    autosize();
    updateSendBtn();
  });
  $("to").addEventListener("input", updateSendBtn);
  $("openOptions").addEventListener("click", () => {
    if (chrome.runtime.openOptionsPage) chrome.runtime.openOptionsPage();
  });
  $("bannerRetry").addEventListener("click", async () => {
    await refreshStatus();
    try {
      await chrome.runtime.sendMessage({ type: "spore:recv" });
    } catch {}
  });
  $("bannerCopy").addEventListener("click", (ev) => copyText(startCommand(), ev.currentTarget));
  for (const btn of document.querySelectorAll(".copy-btn[data-copy-target]")) {
    btn.addEventListener("click", (ev) => {
      const src = document.getElementById(btn.dataset.copyTarget);
      copyText(src ? src.textContent : "", ev.currentTarget);
    });
  }
  $("saveContact").addEventListener("click", async () => {
    const raw = $("to").value.trim();
    if (!raw) return;
    const addr = resolveRecipient(raw, contacts);
    const nick = raw !== addr ? raw : "";
    const btn = $("saveContact");
    try {
      await chrome.runtime.sendMessage({ type: "spore:save-contact", addr, nick });
      btn.textContent = "Saved";
      setTimeout(() => (btn.textContent = "+ Save"), 1200);
    } catch {}
  });
  $("clearHistory").addEventListener("click", async () => {
    if (!confirm("Clear the extension's local message view? spore's own ratchet state is not touched.")) return;
    try {
      await chrome.runtime.sendMessage({ type: "spore:clear-history" });
    } catch {}
  });
  $("walletToggle").addEventListener("click", () => {
    const d = $("walletDetail");
    d.hidden = !d.hidden;
  });
  $("walletCopyAddr").addEventListener("click", (ev) => copyText(wallet?.address || "", ev.currentTarget));
  $("walletSendToggle").addEventListener("click", () => {
    const f = $("walletSendForm");
    f.hidden = !f.hidden;
    $("walletSendToggle").setAttribute("aria-expanded", String(!f.hidden));
    showWalletMsg("");
    if (!f.hidden) $("walletTo").focus();
  });
  $("walletSendForm").addEventListener("submit", doWalletSend);
  $("walletTo").addEventListener("input", updateWalletSendBtn);
  $("walletAmt").addEventListener("input", updateWalletSendBtn);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      if (!port) connectPort();
    }
  });
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  for (const [key, change] of Object.entries(changes)) {
    if (key.startsWith("baseBurn:")) {
      burns.set(key, change.newValue);
      renderThread();
    }
  }
  if (changes.autoBurn) autoBurn = changes.autoBurn.newValue === true;
  if (changes.evmWallet) {
    walletNotice = "";
    evmWallet = changes.evmWallet.newValue;
  }
  if (changes.autoBurn || changes.evmWallet) {
    renderBase();
    renderThread();
  }
  if (changes.history) {
    history = Array.isArray(changes.history.newValue) ? changes.history.newValue : [];
    renderThread();
  }
  if (changes.contacts) {
    contacts = sanitizeContacts(changes.contacts.newValue);
    renderContacts();
  }
  if (changes.unread && Number(changes.unread.newValue) > 0) markRead();
});

chrome.runtime.onMessage.addListener((msg) => {
  if (!msg || msg.__sw !== true) return;
  if (msg.type === "spore:state" && !msg.ok) {
    lastStatus = null;
    lastError = msg.error || "spore web error";
    applyConn();
  }
});

async function init() {
  const s = await chrome.storage.local.get({ history: [], contacts: [], unread: 0, autoBurn: false, evmWallet: null });
  autoBurn = s.autoBurn === true;
  evmWallet = s.evmWallet;
  history = Array.isArray(s.history) ? s.history : [];
  for (const [key, value] of Object.entries(await chrome.storage.local.get(history.map(slotKey).filter(Boolean)))) {
    burns.set(key, value);
  }
  contacts = sanitizeContacts(s.contacts);
  $("cmdStart").textContent = startCommand();
  renderThread();
  renderContacts();
  applyConn();
  bind();
  updateSendBtn();
  await refreshStatus();
  connectPort();
  if (Number(s.unread) > 0) markRead();
  try {
    await chrome.runtime.sendMessage({ type: "spore:recv" });
  } catch {}
}

init();
