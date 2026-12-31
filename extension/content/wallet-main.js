// MAIN-world wallet bridge: discovers injected EVM wallets (EIP-6963, with a
// window.ethereum fallback) and relays provider.request() calls to the
// isolated-world bridge. The extension NEVER sees a private key — the wallet
// extension pops its own approval and returns only the account / tx hash.
//
// This script is injected into loopback pages (see manifest content_scripts)
// because an MV3 side panel cannot touch window.ethereum directly.
(() => {
  const PAGE = "spore-wallet-page";
  const CMD = "spore-wallet-cmd";
  const RES = "spore-wallet-res";

  /** @type {Map<string, {info: any, provider: any}>} */
  const announced = new Map();

  function providerList() {
    const list = [...announced.entries()].map(([id, p]) => ({
      rdns: id,
      name: p.info?.name || "",
      uuid: p.info?.uuid || "",
    }));
    if (!list.length && window.ethereum?.request) {
      list.push({rdns: "legacy.injected", name: window.ethereum.isBraveWallet ? "Brave Wallet" : "Browser wallet"});
    }
    if (window.phantom?.ethereum?.request && !announced.has("app.phantom") &&
        window.phantom.ethereum !== window.ethereum) list.push({rdns:"app.phantom", name:"Phantom"});
    return list;
  }

  function announceHello() {
    try {
      window.postMessage({ source: PAGE, kind: "hello", providers: providerList() }, "*");
    } catch {}
  }

  window.addEventListener("eip6963:announceProvider", (ev) => {
    const detail = ev && ev.detail;
    if (!detail || !detail.provider || typeof detail.provider.request !== "function") return;
    const key = detail.info?.rdns || detail.info?.uuid || "wallet";
    if (typeof key !== "string" || key === "legacy.injected" || key.length > 180) return;
    if (announced.has(key) && announced.get(key).provider !== detail.provider) return;
    announced.set(key, { info: detail.info || {}, provider: detail.provider });
    announceHello();
  });

  function pick(rdns) {
    if (rdns === "legacy.injected") return window.ethereum || null;
    if (rdns) {
      const hit = announced.get(rdns);
      if (hit) return hit.provider;
      for (const a of announced.values()) {
        if (a.info?.rdns === rdns) return a.provider;
      }
      if (rdns === "app.phantom") return window.phantom?.ethereum || null;
      return null;
    }
    for (const a of announced.values()) return a.provider;
    // Legacy fallback: an injected provider that does not speak EIP-6963.
    const legacy = window.ethereum || window.phantom?.ethereum || null;
    return legacy && typeof legacy.request === "function" ? legacy : null;
  }

  window.addEventListener("message", async (ev) => {
    if (ev.source !== window) return;
    const d = ev.data;
    if (!d || d.source !== CMD) return;
    if (d.method === "__announce") {
      try {
        window.dispatchEvent(new Event("eip6963:requestProvider"));
      } catch {}
      announceHello();
      return;
    }
    if (d.id === undefined || d.id === null || d.id < 0) return;
    try {
      if (d.method === "__providers") {
        window.postMessage({ source: RES, id: d.id, ok: true, result: providerList() }, "*");
        return;
      }
      const p = pick(d.rdns);
      if (!p) throw new Error("no EVM wallet provider found on this page");
      const result = await p.request({ method: d.method, params: d.params || [] });
      window.postMessage({ source: RES, id: d.id, ok: true, result }, "*");
    } catch (e) {
      window.postMessage(
        { source: RES, id: d.id, ok: false, error: (e && e.message) || String(e), code: e && e.code },
        "*"
      );
    }
  });

  // Ask page-context wallets to announce themselves now and on load.
  try {
    window.dispatchEvent(new Event("eip6963:requestProvider"));
  } catch {}
  setTimeout(() => {
    try {
      window.dispatchEvent(new Event("eip6963:requestProvider"));
    } catch {}
    announceHello();
  }, 250);
  announceHello();
})();
