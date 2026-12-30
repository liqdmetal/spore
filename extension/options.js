// Options page: daemon URL + token, contacts, local data.

import {
  DEFAULT_BASE_URL,
  SporeClient,
  describeStatus,
  isLoopback,
  normalizeBaseUrl,
  originPattern,
  startCommand,
} from "./lib/spore-api.js";
import { sanitizeContacts, shortAddr, upsertContact } from "./lib/state.js";

const $ = (id) => document.getElementById(id);

function showResult(text, kind) {
  const r = $("result");
  r.hidden = false;
  r.className = "result" + (kind ? " " + kind : "");
  r.textContent = text;
}

async function load() {
  const s = await chrome.storage.local.get({
    baseUrl: DEFAULT_BASE_URL,
    token: "",
    contacts: [],
  });
  $("baseUrl").value = s.baseUrl || DEFAULT_BASE_URL;
  $("token").value = s.token || "";
  $("cmdPreview").textContent = startCommand({
    listen: new URL(normalizeBaseUrl(s.baseUrl || DEFAULT_BASE_URL)).host,
  });
  renderContacts(sanitizeContacts(s.contacts));
}

function renderContacts(contacts) {
  const box = $("contactList");
  box.textContent = "";
  if (!contacts.length) {
    const p = document.createElement("p");
    p.className = "hint";
    p.textContent = "No saved contacts yet.";
    box.appendChild(p);
    return;
  }
  for (const c of contacts) {
    const row = document.createElement("div");
    row.className = "contact";
    const nick = document.createElement("span");
    nick.className = "nick";
    nick.textContent = c.nick;
    const addr = document.createElement("span");
    addr.className = "addr";
    addr.textContent = c.addr;
    addr.title = c.addr;
    const del = document.createElement("button");
    del.type = "button";
    del.textContent = "Remove";
    del.addEventListener("click", async () => {
      const cur = await chrome.storage.local.get({ contacts: [] });
      const next = sanitizeContacts(cur.contacts).filter((x) => x.addr !== c.addr);
      await chrome.storage.local.set({ contacts: next });
      renderContacts(next);
    });
    row.append(nick, addr, del);
    box.appendChild(row);
  }
}

async function saveSettings() {
  const base = normalizeBaseUrl($("baseUrl").value);
  let origin;
  try {
    origin = new URL(base).origin;
  } catch {
    showResult("That is not a valid URL: " + base, "bad");
    return;
  }
  if (!isLoopback(base)) {
    // Optional host permission: must be requested from the click gesture.
    let granted = false;
    try {
      granted = await chrome.permissions.request({ origins: [originPattern(base)] });
    } catch (e) {
      showResult("Permission request failed: " + (e?.message || e), "bad");
      return;
    }
    if (!granted) {
      showResult("Permission for " + origin + " was denied; the extension can only reach loopback daemons without it.", "bad");
      return;
    }
  }
  await chrome.storage.local.set({ baseUrl: base, token: $("token").value });
  $("baseUrl").value = base;
  $("cmdPreview").textContent = startCommand({ listen: new URL(base).host });
  showResult("Saved. Side panel will reconnect to " + base + ".", "ok");
}

async function testConnection() {
  const base = normalizeBaseUrl($("baseUrl").value);
  const client = new SporeClient({ baseUrl: base, token: $("token").value });
  showResult("Probing " + base + " …", "");
  try {
    const st = await client.status();
    const d = describeStatus(st);
    if (d.ok) {
      showResult("OK — " + d.label + " (" + d.detail + ")", "ok");
    } else {
      showResult("Reachable, but not ready: " + d.label + "\n" + d.detail, "bad");
    }
  } catch (e) {
    let msg = e?.message || String(e);
    if (e?.status === 404) {
      msg = "The daemon answered 404 to /e2/status — it is probably an older spore build. Rebuild from this repo (the /e2/status route lives in cmd/spore/main.go).";
    }
    showResult("Not connected: " + msg, "bad");
  }
}

function bind() {
  $("saveSettings").addEventListener("click", saveSettings);
  $("testConn").addEventListener("click", testConnection);
  $("copyCmd").addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    try {
      await navigator.clipboard.writeText($("cmdPreview").textContent);
      btn.textContent = "Copied";
      setTimeout(() => (btn.textContent = "Copy start command"), 1200);
    } catch {}
  });
  $("addContact").addEventListener("click", async () => {
    const addr = $("cAddr").value.trim();
    if (!addr) return;
    const cur = await chrome.storage.local.get({ contacts: [] });
    const next = upsertContact(cur.contacts, { nick: $("cNick").value, addr });
    await chrome.storage.local.set({ contacts: next });
    $("cNick").value = "";
    $("cAddr").value = "";
    renderContacts(next);
  });
  $("cAddr").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      $("addContact").click();
    }
  });
  $("clearHistory").addEventListener("click", async () => {
    if (!confirm("Clear the extension's local message history? spore's own ratchet state is not touched.")) return;
    try {
      await chrome.runtime.sendMessage({ type: "spore:clear-history" });
    } catch {}
    showResult("Local message history cleared.", "ok");
  });
  // Keep the command preview in sync with the URL field.
  $("baseUrl").addEventListener("input", () => {
    try {
      const base = normalizeBaseUrl($("baseUrl").value);
      $("cmdPreview").textContent = startCommand({ listen: new URL(base).host });
    } catch {}
  });
}

load();
bind();
