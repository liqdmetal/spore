// Isolated-world relay: forwards window.postMessage wallet traffic to/from the
// service worker, and answers the service worker's bridge calls. Holds no
// keys and makes no wallet calls itself — wallet-main.js does that in the
// page's MAIN world.
(() => {
  const PAGE = "spore-wallet-page";
  const CMD = "spore-wallet-cmd";
  const RES = "spore-wallet-res";

  let seq = 0;
  /** @type {Map<number, {resolve: Function, reject: Function}>} */
  const pending = new Map();

  window.addEventListener("message", (ev) => {
    if (ev.source !== window) return;
    const d = ev.data;
    if (!d || typeof d !== "object") return;
    if (d.source === PAGE) {
      try {
        chrome.runtime
          .sendMessage({ type: "spore:wallet-bridge-hello", providers: d.providers || [] })
          .catch(() => {});
      } catch {}
      return;
    }
    if (d.source === RES) {
      const p = pending.get(d.id);
      if (!p) return;
      pending.delete(d.id);
      if (d.ok) p.resolve(d.result);
      else p.reject(Object.assign(new Error(d.error || "wallet error"), { code: d.code }));
    }
  });

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || msg.type !== "spore:wallet-bridge-call") return;
    if (location.origin !== msg.bridgeOrigin || location.pathname !== "/bridge") {
      sendResponse({ ok: false, error: "Wallet bridge changed" });
      return;
    }
    if (msg.method === "__ping") {
      sendResponse({ok: true});
      return;
    }
    if (msg.method === "__announce") {
      // Fire-and-forget: ask the page to re-announce its EIP-6963 providers.
      window.postMessage({ source: CMD, id: -1, method: "__announce", params: [] }, "*");
      sendResponse({ ok: true });
      return;
    }
    const id = ++seq;
    const timer = setTimeout(() => {
      if (pending.delete(id)) sendResponse({ ok: false, error: "wallet did not answer (no provider on this page?)", kind: "nowallet" });
    }, msg.method === "__providers" ? 2500 : 120000);
    pending.set(id, {
      resolve: (result) => {
        clearTimeout(timer);
        sendResponse({ ok: true, result });
      },
      reject: (e) => {
        clearTimeout(timer);
        sendResponse({ ok: false, error: e.message || String(e), kind: "wallet", code: e.code });
      },
    });
    window.postMessage({ source: CMD, id, method: msg.method, params: msg.params, rdns: msg.rdns }, "*");
    return true; // async reply
  });
})();
