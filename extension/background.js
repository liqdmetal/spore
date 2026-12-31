// Service worker: the only context that talks to the local spore web daemon.
//
// Why here and not in the side panel: /e2/recv consumes mail (the daemon moves
// its cursor), so there must be exactly one consumer. The panel asks this
// worker to poll while it is open; a chrome.alarms backstop polls when no panel
// is open so the toolbar badge can show unread mail. All received messages are
// persisted to chrome.storage.local before being acknowledged to anyone.
//
// The worker never holds spore keys. It forwards to the user's own daemon.

import { DEFAULT_BASE_URL, SporeClient } from "./lib/spore-api.js";
import { burnSlot, slotKey } from "./lib/base-burn.js";
import { appendHistory, mergeIncoming, newId, sanitizeContacts } from "./lib/state.js";

const POLL_ALARM = "spore-poll";
const PANEL_POLL_MS = 4000;

/** @type {Set<chrome.runtime.Port>} */
const panelPorts = new Set();
let panelTimer = null;
let inFlightPoll = null;
let lastError = null;
let lastStatus = null;

// ---- EVM wallet bridge (Phantom / MetaMask / Rabby via EIP-1193) ----
// The content scripts on loopback tabs relay provider.request() here. This
// worker never sees a private key: the wallet extension signs inside its own
// process and returns only an address / tx hash.
// A worker can restart without the content script announcing itself again.
// Rediscover only /bridge on the configured daemon, including its exact port.
async function walletBridge(open = false) {
  const { baseUrl } = await chrome.storage.local.get({ baseUrl: DEFAULT_BASE_URL });
  const url = new URL("/bridge", baseUrl);
  if (url.protocol !== "http:" || !["127.0.0.1", "localhost"].includes(url.hostname))
    throw Error("Choose a loopback Spore daemon for the wallet bridge");
  const tabs = await chrome.tabs.query({ url: "http://" + url.hostname + "/bridge*" });
  // Tabs left over from an extension update can have the right URL but
  // no working content script. Only probe discovery, never replay wallet RPC.
  const candidates = tabs.filter(t => !t.discarded && t.url &&
    new URL(t.url).origin === url.origin && new URL(t.url).pathname === "/bridge");
  candidates.sort((a, b) => Number(b.active) - Number(a.active) || b.id - a.id);
  for (const tab of candidates) {
    if ((await bridgeCall({ method: "__ping" }, tab)).ok) return tab;
  }
  if (!open) return;
  const tab = await chrome.tabs.create({ url: url.href, active: false });
  for (let i = 0; i < 40; i++) {
    await new Promise(resolve => setTimeout(resolve, 100));
    const current = await chrome.tabs.get(tab.id);
    if (current.status === "complete" && current.url === url.href &&
        (await bridgeCall({ method: "__ping" }, current)).ok) return current;
  }
  throw Error("Bridge unavailable. Allow Spore site access to " + url.origin + " and reload the extension.");
}

function evmChainName(id) {
  switch (Number(id)) {
    case 8453:
      return "Base";
    case 84532:
      return "Base Sepolia";
    case 1:
      return "Ethereum";
    case 31337:
      return "Anvil";
    default:
      return id ? "chain " + id : "unknown chain";
  }
}

async function bridgeCall(msg, tab) {
  tab ||= await walletBridge();
  if (!tab) {
    return {
      ok: false,
      error: "No wallet bridge tab. Click Connect wallet in the side panel.",
      kind: "nobridge",
    };
  }
  try {
    const r = await chrome.tabs.sendMessage(tab.id, { type: "spore:wallet-bridge-call", ...msg, bridgeOrigin: new URL(tab.url).origin }, { frameId: 0 });
    if (r) return r;
  } catch {}
  return { ok: false, error: "wallet bridge tab is not responding — reload the page", kind: "nobridge" };
}

async function evmWalletConnect(rdns, open = false, discover = false) {
  const tab = await walletBridge(open);
  const ann = await bridgeCall({ method: "__announce" }, tab);
  if (!ann.ok) return ann;
  let list;
  for (const delay of [300, 500, 900, 1300]) {
    await new Promise(resolve => setTimeout(resolve, delay));
    list = await bridgeCall({ method: "__providers" }, tab);
    if (!list.ok || list.result?.length) break;
    await bridgeCall({ method: "__announce" }, tab);
  }
  if (!list.ok || !Array.isArray(list.result)) return { ok: false, error: "Wallet discovery failed" };
  const providers = list.result;
  if (discover || !providers.length || (!rdns && providers.length > 1)) {
    return { ok: false, providers, error: providers.length ? "Choose a wallet and click Connect wallet." : "No wallet detected. Unlock your wallet in this browser profile, allow site access to " + new URL(tab.url).origin + " and refresh the bridge tab." };
  }
  rdns ||= providers[0]?.rdns || "";
  const acc = await bridgeCall({ method: "eth_requestAccounts", params: [], rdns }, tab);
  if (!acc.ok) return acc;
  const accounts = Array.isArray(acc.result) ? acc.result : [];
  if (!/^0x[0-9a-f]{40}$/i.test(accounts[0])) return { ok: false, error: "wallet returned no valid account", kind: "wallet" };
  const chain = await bridgeCall({ method: "eth_chainId", params: [], rdns }, tab);
  if (!chain.ok || !/^0x[0-9a-f]+$/i.test(chain.result)) return { ok: false, error: "Cannot confirm wallet network" };
  let chainId = 0;
  if (chain.ok && typeof chain.result === "string") {
    chainId = parseInt(chain.result, 16) || 0;
  }
  const info = providers.find(p => rdns && p.rdns === rdns) || {};
  const evmWallet = {
    address: accounts[0],
    chainId,
    chainName: evmChainName(chainId),
    rdns: rdns || info.rdns || "",
    provider: info.name || "",
    connectedAt: Date.now(),
  };
  await chrome.storage.local.set({ evmWallet });
  await broadcast({ type: "spore:update", reason: "evm-wallet" });
  return { ok: true, wallet: evmWallet };
}

// EVM carrier (/e2/send answered {unsigned}): the daemon cannot sign, so ask
// the connected wallet to submit the deliver() call. The wallet's own address
// is the sender; the chain must match what the daemon expects.
async function checkWallet(want, switchBase = false) {
  const cur = await chrome.storage.local.get({ evmWallet: null });
  const wallet = cur.evmWallet;
  if (!wallet || !wallet.address) {
    return {
      ok: false,
      error: "no EVM wallet connected — open Settings → Connect wallet, then send again",
      kind: "evm-nowallet",
    };
  }
  let have = Number(wallet.chainId) || 0;
  let haveName = wallet.chainName || evmChainName(have);
  // Ask the wallet for its live chain: the user may have switched networks
  // after connecting.
  const tab = await walletBridge();
  if (!tab) return { ok: false, error: "Open the wallet bridge and reconnect" };
  const call = (method, params = []) => bridgeCall({ method, params, rdns: wallet.rdns }, tab);
  let ch = await call("eth_chainId");
  if (switchBase && want === 8453 && ch.ok && /^0x[0-9a-f]+$/i.test(ch.result) && Number(ch.result) !== want) {
    const switched = await call("wallet_switchEthereumChain", [{ chainId: "0x2105" }]);
    if (!switched.ok) return { ok: false, error: switched.error || "Network switch declined" };
    ch = await call("eth_chainId");
  }
  if (!want || !ch.ok || !/^0x[0-9a-f]+$/i.test(ch.result))
    return { ok: false, error: "Cannot verify wallet network", kind: "evm-chain" };
  if (ch.ok && typeof ch.result === "string") {
    const live = parseInt(ch.result, 16) || 0;
    if (live !== have) {
      have = live;
      haveName = evmChainName(have);
      await chrome.storage.local.set({ evmWallet: { ...wallet, chainId: have, chainName: haveName } });
      await broadcast({ type: "spore:update", reason: "evm-wallet" });
    }
  }
  if (want && have !== want) {
    return {
      ok: false,
      error: `wallet is on ${haveName} (chain ${have}) but the daemon expects chain ${want}. ` +
        (want === 8453 ? "Click Switch to Base in the side panel." : "Switch networks in your wallet."),
      kind: "evm-chain",
    };
  }
  const accounts = await call("eth_accounts");
  if (!accounts.ok || accounts.result?.[0]?.toLowerCase() !== wallet.address.toLowerCase())
    return { ok: false, error: "Wallet account changed. Reconnect the sender.", kind: "evm-account" };
  return { ok: true, wallet: { ...wallet, chainId: have, chainName: haveName }, tab };
}

async function signEVMUnsigned(unsigned) {
  const want = Number(unsigned.chain_id) || 0;
  const checked = await checkWallet(want);
  if (!checked.ok) return checked;
  const {wallet, tab} = checked;
  const tx = {
    from: wallet.address,
    to: unsigned.to,
    data: unsigned.data,
    value: unsigned.value || "0x0",
  };
  tx.chainId = "0x" + want.toString(16);
  const sent = await bridgeCall({ method: "eth_sendTransaction", params: [tx], rdns: wallet.rdns }, tab);
  if (!sent.ok) {
    return { ok: false, error: "wallet did not send the transaction: " + (sent.error || "rejected"), kind: "evm-sign" };
  }
  const txid = typeof sent.result === "string" ? sent.result : "";
  if (!/^0x[0-9a-fA-F]{64}$/.test(txid)) {
    return { ok: false, error: "wallet returned no transaction hash: " + String(sent.result).slice(0, 80), kind: "evm-sign" };
  }
  return { ok: true, txid };
}

async function getSettings() {
  const s = await chrome.storage.local.get({ baseUrl: DEFAULT_BASE_URL, token: "" });
  return { baseUrl: s.baseUrl || DEFAULT_BASE_URL, token: s.token || "" };
}

async function makeClient() {
  return new SporeClient(await getSettings());
}

async function broadcast(msg) {
  try {
    await chrome.runtime.sendMessage({ ...msg, __sw: true });
  } catch {
    // No open page is listening. That is normal.
  }
}

async function setBadge(n) {
  try {
    await chrome.action.setBadgeText({ text: n > 0 ? String(n) : "" });
    await chrome.action.setBadgeBackgroundColor({ color: "#5eead4" });
    if (chrome.action.setBadgeTextColor && n > 0) {
      await chrome.action.setBadgeTextColor({ color: "#04121a" });
    }
  } catch {
    // Badge is best-effort.
  }
}

function panelOpen() {
  return panelPorts.size > 0;
}

async function probe() {
  try {
    const st = await (await makeClient()).status();
    lastStatus = st;
    lastError = null;
    return { ok: true, status: st };
  } catch (e) {
    lastStatus = null;
    lastError = e.message || String(e);
    return { ok: false, error: lastError, kind: e.kind || "error" };
  }
}

// Keep burns separate from polling: a wallet prompt must never stall the inbox.
const burning = new Set();
let burnQueue = Promise.resolve();
let historyGeneration = 0;
function requestBurn(m, automatic) {
  const key = slotKey(m);
  const generation = historyGeneration;
  if (!key || burning.has(key)) return;
  burning.add(key);
  burnQueue = burnQueue.then(async () => {
    const cur = await chrome.storage.local.get([key, "evmWallet", "autoBurn", "baseUrl"]);
    let state = cur[key];
    if (generation !== historyGeneration || state?.verified ||
        (automatic && (!panelOpen() || cur.autoBurn !== true || state))) return;
    const save = async next => {
      if (generation !== historyGeneration) return;
      state = next;
      await chrome.storage.local.set({ [key]: next });
    };
    try {
      const wallet = cur.evmWallet;
      if (!wallet?.address) throw Error("Connect the recipient wallet");
      const origin = new URL(cur.baseUrl || DEFAULT_BASE_URL).origin;
      const tab = await walletBridge();
      if (!tab) throw Error("Wallet bridge closed. Click Connect wallet.");
      const rpc = async (method, params) => {
        if (generation !== historyGeneration) throw Error("History cleared");
        const currentTab = await chrome.tabs.get(tab.id);
        if (currentTab.url !== tab.url || new URL(currentTab.url).origin !== origin) throw Error("Wallet bridge changed");
        if (method === "eth_sendTransaction") {
          const current = await chrome.storage.local.get(["baseUrl", "autoBurn", "evmWallet"]);
          if (new URL(current.baseUrl || DEFAULT_BASE_URL).origin !== origin ||
              current.evmWallet?.address !== wallet.address || current.evmWallet?.rdns !== wallet.rdns ||
              (automatic && (!panelOpen() || current.autoBurn !== true))) {
            throw Object.assign(Error("Burn paused"), { code: 4001 });
          }
        }
        if (generation !== historyGeneration) throw Error("History cleared");
        const r = await bridgeCall({ method, params, rdns: wallet.rdns }, tab);
        if (!r?.ok) throw Object.assign(Error(r?.error || "Wallet unavailable"), { code: r?.code });
        return r.result;
      };
      await burnSlot(m, wallet, rpc, save, state, true);
      for (let i = 0; state?.status === "Burn submitted" && i < 12; i++) {
        await new Promise(resolve => setTimeout(resolve, 2000));
        await burnSlot(m, wallet, rpc, save, state, false);
      }
    } catch (err) {
      const rejected = err.code === 4001 && !state?.txid;
      await save({ ...state, locked: !rejected && !!state?.locked,
        status: rejected ? "Burn declined" : String(err.message).slice(0, 110) });
    }
  }).catch(console.error).finally(() => burning.delete(key));
}

async function pollOnce() {
  if (inFlightPoll) return inFlightPoll;
  inFlightPoll = (async () => {
    const client = await makeClient();
    try {
      const msgs = await client.recv();
      const cur = await chrome.storage.local.get({ history: [], unread: 0, autoBurn: false });
      const { history, added } = mergeIncoming(cur.history, msgs);
      let unread = Number(cur.unread) || 0;
      if (added.length) {
        if (panelOpen()) {
          unread = 0;
        } else {
          unread += added.length;
        }
        await chrome.storage.local.set({ history, unread });
        if (panelOpen() && cur.autoBurn === true) {
          const saved = new Set(history.map(m => m.id));
          for (const m of added) if (saved.has(m.id)) requestBurn(m, true);
        }
        await setBadge(unread);
        await broadcast({ type: "spore:update", reason: "incoming", count: added.length });
      } else if (panelOpen() && unread !== 0) {
        await chrome.storage.local.set({ unread: 0 });
        await setBadge(0);
      }
      lastError = null;
      return { ok: true, added: added.length };
    } catch (e) {
      lastError = e.message || String(e);
      await broadcast({ type: "spore:state", ok: false, error: lastError, kind: e.kind || "error" });
      return { ok: false, error: lastError, kind: e.kind || "error" };
    } finally {
      inFlightPoll = null;
    }
  })();
  return inFlightPoll;
}

async function sendMessageToPeer(to, msg) {
  const recipient = String(to || "").trim();
  const text = String(msg || "");
  if (!recipient || !text.trim()) {
    return { ok: false, error: "recipient and message are required", kind: "input" };
  }
  const client = await makeClient();
  try {
    // Preparing a message writes a body and starts a session. Check first,
    // then recheck against the unsigned transaction immediately before signing.
    const status = await client.status();
    if (status.chain === "evm" && status.chain_id) {
      const ready = await checkWallet(status.chain_id);
      if (!ready.ok) return ready;
    }
    const r = await client.send(recipient, text);
    let txid = r.txid || "";
    const viaEVM = !!r.unsigned;
    if (viaEVM) {
      // EVM carrier: the daemon answered with an unsigned deliver() tx; the
      // browser wallet must sign and broadcast it before the send counts.
      const signed = await signEVMUnsigned(r.unsigned);
      if (!signed.ok) {
        lastError = signed.error;
        await broadcast({ type: "spore:state", ok: false, error: lastError, kind: signed.kind || "evm-sign" });
        return signed;
      }
      txid = signed.txid;
    }
    const cur = await chrome.storage.local.get({ history: [] });
    const history = appendHistory(cur.history, [
      {
        id: newId("o"),
        dir: "out",
        peer: recipient,
        text,
        txid,
        via: viaEVM ? "evm" : "",
        session: r.session || "",
        ts: Date.now(),
      },
    ]);
    await chrome.storage.local.set({ history });
    lastError = null;
    await broadcast({ type: "spore:update", reason: "sent" });
    return { ok: true, txid, via: viaEVM ? "evm" : "", session: r.session || "" };
  } catch (e) {
    lastError = e.message || String(e);
    await broadcast({ type: "spore:state", ok: false, error: lastError, kind: e.kind || "error" });
    return { ok: false, error: lastError, kind: e.kind || "error" };
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || msg.__sw) return; // ignore our own broadcasts
  (async () => {
    switch (msg.type) {
      case "spore:burn": {
        if (_sender.url?.split(/[?#]/)[0] !== chrome.runtime.getURL("sidepanel.html")) {
          sendResponse({ ok: false });
          break;
        }
        const { history } = await chrome.storage.local.get({ history: [] });
        const entry = history.find(m => m.id === msg.id);
        requestBurn(entry, false);
        sendResponse({ ok: !!entry });
        break;
      }
      case "spore:status":
        sendResponse(await probe());
        break;
      case "spore:recv":
        sendResponse(await pollOnce());
        break;
      case "spore:send":
        sendResponse(await sendMessageToPeer(msg.to, msg.msg));
        break;
      case "spore:wallet-status": {
        try {
          const wallet = await (await makeClient()).walletStatus();
          sendResponse({ ok: true, wallet });
        } catch (e) {
          sendResponse({ ok: false, error: e.message || String(e), kind: e.kind || "error" });
        }
        break;
      }
      case "spore:wallet-send": {
        const to = String(msg.to || "").trim();
        const amount = String(msg.amount || "").trim();
        if (!to || !amount) {
          sendResponse({ ok: false, error: "address and amount are required", kind: "input" });
          break;
        }
        try {
          const r = await (await makeClient()).walletSend(to, amount);
          sendResponse({ ok: true, ...r });
        } catch (e) {
          sendResponse({ ok: false, error: e.message || String(e), kind: e.kind || "error" });
        }
        break;
      }
      case "spore:wallet-bridge-hello": {
        sendResponse({ ok: true });
        break;
      }
      case "spore:evm-wallet-state": {
        const cur = await chrome.storage.local.get({ evmWallet: null });
        const tab = await walletBridge();
        const providers = tab ? (await bridgeCall({ method: "__providers" }, tab)).result : [];
        sendResponse({
          ok: true,
          wallet: cur.evmWallet || null,
          providers: providers || [],
          bridgeTabs: tab ? 1 : 0,
        });
        break;
      }
      case "spore:switch-base": {
        if (_sender.url?.split(/[?#]/)[0] !== chrome.runtime.getURL("sidepanel.html") ||
            (await (await makeClient()).status()).chain_id !== 8453) {
          sendResponse({ ok: false, error: "Select a Base daemon first." });
          break;
        }
        const result = await checkWallet(8453, true);
        sendResponse({ok: result.ok, wallet: result.wallet, error: result.error});
        break;
      }
      case "spore:evm-wallet-connect":
        sendResponse(await evmWalletConnect(msg.rdns, msg.open === true, msg.discover === true));
        break;
      case "spore:evm-wallet-call": {
        if (!msg.method || typeof msg.method !== "string") {
          sendResponse({ ok: false, error: "method is required", kind: "input" });
          break;
        }
        sendResponse(await bridgeCall({ method: msg.method, params: msg.params || [], rdns: msg.rdns }));
        break;
      }
      case "spore:evm-wallet-disconnect":
        await chrome.storage.local.remove("evmWallet");
        await broadcast({ type: "spore:update", reason: "evm-wallet" });
        sendResponse({ ok: true });
        break;
      case "spore:mark-read":
        await chrome.storage.local.set({ unread: 0 });
        await setBadge(0);
        sendResponse({ ok: true });
        break;
      case "spore:clear-history": {
        historyGeneration++;
        await chrome.storage.local.set({ history: [], unread: 0 });
        const keys = Object.keys(await chrome.storage.local.get(null));
        await chrome.storage.local.remove(keys.filter(key => key.startsWith("baseBurn:")));
        await setBadge(0);
        await broadcast({ type: "spore:update", reason: "cleared" });
        sendResponse({ ok: true });
        break;
      }
      case "spore:save-contact": {
        const cur = await chrome.storage.local.get({ contacts: [] });
        const contacts = sanitizeContacts(cur.contacts);
        const addr = String(msg.addr || "").trim();
        if (addr && !contacts.some((c) => c.addr === addr)) {
          contacts.unshift({ addr, nick: String(msg.nick || "").trim() || addr.slice(0, 16) });
          await chrome.storage.local.set({ contacts: contacts.slice(0, 200) });
        }
        sendResponse({ ok: true, contacts });
        break;
      }
      default:
        sendResponse({ ok: false, error: "unknown message: " + msg.type });
    }
  })().catch(err => sendResponse({ok: false, error: err.message || "Spore request failed"}));
  return true; // keep the channel open for the async reply
});

function startPanelPolling() {
  if (panelTimer) return;
  panelTimer = setInterval(async () => {
    await pollOnce();
    for (const port of panelPorts) {
      try {
        port.postMessage({ type: "tick", ok: lastError === null, error: lastError });
      } catch {
        // Port closing; onDisconnect cleans it up.
      }
    }
  }, PANEL_POLL_MS);
}

function stopPanelPolling() {
  if (panelTimer) {
    clearInterval(panelTimer);
    panelTimer = null;
  }
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== "spore-panel") return;
  panelPorts.add(port);
  startPanelPolling();
  probe().then((r) => {
    try {
      port.postMessage({ type: "status", ...r });
    } catch {}
  });
  pollOnce();
  port.onDisconnect.addListener(() => {
    panelPorts.delete(port);
    if (panelPorts.size === 0) stopPanelPolling();
  });
});

async function ensureAlarm() {
  try {
    const a = await chrome.alarms.get(POLL_ALARM);
    if (!a) chrome.alarms.create(POLL_ALARM, { periodInMinutes: 0.5, delayInMinutes: 0.5 });
  } catch {}
}

async function restoreBadge() {
  try {
    const { unread } = await chrome.storage.local.get({ unread: 0 });
    await setBadge(Number(unread) || 0);
  } catch {}
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === POLL_ALARM) pollOnce();
});

async function configureInbox() {
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  } catch {
    // Chromium builds without a side panel can still run the same inbox.
    await chrome.action.setPopup({ popup: "sidepanel.html" });
  }
}
chrome.runtime.onInstalled.addListener(() => {
  configureInbox();
  ensureAlarm();
  restoreBadge();
});

chrome.runtime.onStartup?.addListener(() => {
  ensureAlarm();
  restoreBadge();
});

// Side panel opens on toolbar-icon click; alarms re-check. Never drains mail
// unless the daemon is reachable and a user configured it.
configureInbox();
ensureAlarm();
restoreBadge();
